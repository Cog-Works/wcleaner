//! Junk Files is a review flow, not a select-and-delete shortcut. A portal
//! owns consent to one immutable snapshot; a fresh inventory or changed mask
//! cannot silently broaden it. A receipt is delivered only by the typed job.
mod failure;
mod receipt;
pub(super) use failure::failure_detail;
pub(super) use receipt::Receipt;
use receipt::{Outcome, Totals};

use super::{
    DesktopData, DesktopExec, DesktopModule, JunkInventory, execute_junk_cleanup, scaled_font,
    spawn_desktop_report,
};
use crate::{
    motion,
    precision::{action, colors, control, heading, icon, phrase as copy, rule, space},
    precision_modules::{self as ui, junk_selection, size},
};
use std::{cell::RefCell, rc::Rc};
use wcleaner_core::{CleanupTarget, is_protected_user_document_name, stable_hex_digest};
use zgx::{
    compose::prelude::*, container_query::Query, input::InputEvent, reactive::Signal,
    semantics::Role,
};

#[derive(Clone, Debug, PartialEq, Eq)]
struct Scope {
    revision: u64,
    query: String,
}

impl Scope {
    fn current(exec: &DesktopExec) -> Self {
        Self {
            revision: exec.data.with_untracked(|data| data.revision),
            query: exec.cleanup.search(),
        }
    }
}

struct Review {
    scope: Scope,
    scan: Rc<JunkInventory>,
    rows: Vec<usize>,
    bytes: u64,
}

impl Review {
    fn selected(scope: Scope, scan: Rc<JunkInventory>, selected: &[bool]) -> Option<Self> {
        if scan.target_seed.trim().is_empty() || selected.len() != scan.rows.len() {
            return None;
        }
        // An index into the visible filtered table is never a target identity.
        // Use only the current scan's policy-eligible, visible, unique files.
        let allowed = junk_selection(&scan, &scope.query.to_lowercase());
        let mut rows = Vec::new();
        let mut bytes = 0u64;
        for (i, checked) in selected.iter().enumerate() {
            if *checked {
                let file = &scan.rows[i];
                let name = file.path.rsplit(['/', '\\']).next()?;
                if !allowed[i] || name.is_empty() || is_protected_user_document_name(name) {
                    return None;
                }
                rows.push(i);
                bytes = bytes.checked_add(file.reclaimable_bytes)?;
            }
        }
        (!rows.is_empty()).then_some(Self {
            scope,
            scan,
            rows,
            bytes,
        })
    }

    fn targets(&self) -> Vec<CleanupTarget> {
        self.rows
            .iter()
            .map(|i| CleanupTarget::File {
                path: self.scan.rows[*i].path.clone(),
            })
            .collect()
    }

    fn is_current(&self, exec: &DesktopExec) -> bool {
        let ui = &exec.cleanup;
        ui.on_junk_page()
            && !exec.running.with_untracked(|busy| *busy)
            && self.scope == Scope::current(exec)
            && exec
                .data
                .with_untracked(|data| Rc::ptr_eq(&data.junk_inventory, &self.scan))
            && ui.selection.with_untracked(|selected| {
                selected.len() == self.scan.rows.len()
                    && selected
                        .iter()
                        .enumerate()
                        .filter_map(|(i, yes)| yes.then_some(i))
                        .eq(self.rows.iter().copied())
            })
    }
}

#[derive(Default)]
struct State {
    selection_scope: Option<Scope>,
    review: Option<Rc<Review>>,
    pending: Option<Rc<Review>>,
    receipt: Option<Rc<Completion>>,
}

struct Completion {
    scope: Scope,
    receipt: Receipt,
    totals: Totals,
    ticket: motion::DustTicket,
    sizes: Rc<Vec<u64>>,
    tiles: Rc<Vec<motion::ReceiptTile>>,
    status: String,
    protected: usize,
    partial: bool,
}

impl Completion {
    fn new(review: &Review, receipt: Receipt, status: String) -> Option<Self> {
        if receipt.outcomes.len() != review.rows.len() {
            return None;
        }
        let totals = receipt.totals()?;
        let eligible = junk_selection(&review.scan, &review.scope.query);
        let sizes = review
            .scan
            .rows
            .iter()
            .zip(&eligible)
            .map(|(file, allowed)| if *allowed { file.reclaimable_bytes } else { 0 })
            .collect::<Vec<_>>();
        let mut tiles = vec![motion::ReceiptTile::Inactive; sizes.len()];
        for (&index, outcome) in review.rows.iter().zip(&receipt.outcomes) {
            if !eligible.get(index).copied().unwrap_or(false) {
                return None;
            }
            tiles[index] = match outcome {
                Outcome::Vault(_) | Outcome::RecycleBin(_) => motion::ReceiptTile::Removed,
                Outcome::Failed | Outcome::NotCompleted => motion::ReceiptTile::Unchanged,
                Outcome::Absent => motion::ReceiptTile::Inactive,
            };
        }
        Some(Self {
            scope: review.scope.clone(),
            ticket: motion::DustTicket::new(!receipt.interrupted && totals.moved > 0),
            receipt,
            totals,
            sizes: Rc::new(sizes),
            tiles: Rc::new(tiles),
            status,
            protected: review.scan.protected_documents_excluded,
            partial: review.scan.truncated || review.scan.issue_count > 0,
        })
    }
}

#[derive(Clone)]
pub(super) struct CleanupUi {
    pub(crate) revision: Signal<u64>,
    pub(crate) selection: Signal<Vec<bool>>,
    route: Signal<DesktopModule>,
    query: Signal<String>,
    offset: Signal<f32>,
    history_available: bool,
    state: Rc<RefCell<State>>,
}

impl CleanupUi {
    pub(super) fn new(
        revision: Signal<u64>,
        offset: Signal<f32>,
        selection: Signal<Vec<bool>>,
        route: Signal<DesktopModule>,
        query: Signal<String>,
        history_available: bool,
    ) -> Self {
        Self {
            revision,
            selection,
            route,
            query,
            offset,
            history_available,
            state: Rc::default(),
        }
    }

    fn on_junk_page(&self) -> bool {
        self.route
            .with_untracked(|module| *module == DesktopModule::JunkFiles)
    }

    // Match the shell's switch key. A case-only edit needn't remount the
    // list, so captured callbacks must use that same search identity.
    fn search(&self) -> String {
        self.query.with_untracked(|query| query.to_lowercase())
    }

    fn redraw(&self) {
        self.revision.update(|v| *v = v.wrapping_add(1));
    }

    pub(super) fn is_open(&self) -> bool {
        self.state.borrow().review.is_some()
    }

    /// The receipt already presents this exact completion message in detail.
    /// Never hide a later refresh, warning or error, even on the same page.
    pub(super) fn shows_status(&self, message: &str, language: &str) -> bool {
        self.on_junk_page()
            && self.state.borrow().receipt.as_ref().is_some_and(|done| {
                if self.search() != done.scope.query {
                    return false;
                }
                let Some(after) = message.strip_prefix(done.status.as_str()) else {
                    return false;
                };
                // The automatic inventory refresh can remount the page. Don't
                // shift the chart to display a duplicate status, but show any
                // different warning or diagnosis as soon as it arrives.
                after.is_empty()
                    || after.strip_prefix("; ").is_some_and(|refresh| {
                        refresh
                            == wcleaner_core::resources::tr(language, "status.inventory-loading")
                            || refresh.starts_with("Inventory refreshed incrementally: ")
                    })
            })
    }

    pub(super) fn invalidate(&self, data: &DesktopData) {
        let changed = {
            let mut state = self.state.borrow_mut();
            let cleared = state.review.take().is_some();
            let away = !self.on_junk_page();
            let query = self.search();
            if state.pending.as_ref().is_some_and(|job| {
                away || query != job.scope.query
                    || data.revision != job.scope.revision
                    || !Rc::ptr_eq(&data.junk_inventory, &job.scan)
            }) {
                state.pending = None;
            }
            let discard = away
                || state
                    .receipt
                    .as_ref()
                    .is_some_and(|done| query != done.scope.query);
            cleared | (discard && state.receipt.take().is_some())
        };
        if changed {
            self.redraw();
        }
    }

    pub(crate) fn clear_receipt(&self) {
        let removed = {
            let mut state = self.state.borrow_mut();
            // Dropping presentation does not alter the journal or abort a
            // verified backup. A late callback may not restart the effect.
            state.pending = None;
            state.receipt.take().is_some()
        };
        if removed {
            self.redraw();
        }
    }

    fn take_pending(&self, job: &Rc<Review>) -> bool {
        let mut state = self.state.borrow_mut();
        if !state.pending.as_ref().is_some_and(|j| Rc::ptr_eq(j, job)) {
            return false;
        }
        state.pending = None;
        true
    }

    fn take_review(&self, review: &Rc<Review>) -> bool {
        // Comparing the instance as well as the inventory prevents a second
        // click on a retired portal from consuming a later, identical review.
        let mut state = self.state.borrow_mut();
        if !state.review.as_ref().is_some_and(|r| Rc::ptr_eq(r, review)) {
            return false;
        }
        state.review = None;
        drop(state);
        self.redraw();
        true
    }

    fn begin(&self, exec: &DesktopExec, review: Rc<Review>, language: &str) {
        if !self.take_review(&review) || !review.is_current(exec) {
            return;
        }
        self.state.borrow_mut().pending = Some(review.clone());
        let targets = review.targets();
        let count = targets.len().to_string();
        // Bind the job to the exact checked subset, not all automatic targets.
        let seed = stable_hex_digest(format!("{}|{targets:?}", review.scan.target_seed).as_bytes());
        let progress = wcleaner_core::resources::trf(language, "junk.cleaning", &[&count]);
        spawn_desktop_report(
            exec,
            progress,
            move || execute_junk_cleanup(targets, seed),
            move |exec, receipt| {
                let ui = &exec.cleanup;
                if !ui.take_pending(&review)
                    || !ui.on_junk_page()
                    || Scope::current(exec) != review.scope
                    || !exec
                        .data
                        .with_untracked(|data| Rc::ptr_eq(&data.junk_inventory, &review.scan))
                {
                    return;
                }
                let Some(done) =
                    Completion::new(&review, receipt, exec.status.with_untracked(Clone::clone))
                else {
                    return;
                };
                ui.offset.set(0.);
                ui.state.borrow_mut().receipt = Some(Rc::new(done));
                ui.redraw();
            },
        );
    }
}

pub(super) fn page(
    cx: &Context,
    exec: Option<&Rc<DesktopExec>>,
    language: &str,
    files: impl FnOnce() -> View,
) -> View {
    let Some(exec) = exec else { return files() };
    let ui = &exec.cleanup;
    let scope = Scope::current(exec);
    let (review, completion) = {
        let mut state = ui.state.borrow_mut();
        if state.selection_scope.as_ref() != Some(&scope) {
            state.selection_scope = Some(scope.clone());
            state.review = None;
            let mask = exec
                .data
                .with_untracked(|data| junk_selection(&data.junk_inventory, &scope.query));
            drop(state);
            ui.selection.set(mask);
            state = ui.state.borrow_mut();
        }
        // The host automatically refreshes once after each job. Preserve
        // its receipt across that refresh, not a subsequent manual rescan.
        if state.receipt.as_ref().is_some_and(|done| {
            done.scope.query != scope.query
                || scope.revision > done.scope.revision.saturating_add(1)
        }) {
            state.receipt = None;
        }
        (state.review.clone(), state.receipt.clone())
    };
    if let Some(done) = completion {
        return completed(exec, &done, language);
    }
    let page = files();
    if let Some(review) = review {
        page.child(dialog(cx, exec, review, language))
    } else {
        page
    }
}

pub(crate) fn review_button(
    exec: Option<Rc<DesktopExec>>,
    inventory: Rc<JunkInventory>,
    selected: Signal<Vec<bool>>,
    language: &str,
) -> View {
    let c = colors();
    let title = copy(language, "Review cleanup", "Bereinigung prüfen");
    let prompt = control(title, true)
        .id("junk-clean")
        .min_h(48.)
        .max_w_percent(100.)
        .px(space::PAGE)
        .child(icon("trash-2", c.on_accent(), 17.));
    let Some(exec) = exec else {
        return prompt.child(text(title)).disabled(true);
    };
    let scope = Scope::current(&exec);
    let scan = inventory.clone();
    let busy = exec.running.clone();
    let mask = selected.clone();
    let title = title.to_owned();
    let message = copy(
        language,
        "The selection changed. Review it again.",
        "Die Auswahl hat sich geändert. Bitte erneut prüfen.",
    )
    .to_owned();
    prompt
        .child(
            text_signal(move || {
                let bytes = selected.with(|mask| {
                    mask.iter()
                        .zip(&scan.rows)
                        .filter(|(checked, _)| **checked)
                        .fold(0u64, |sum, (_, row)| {
                            sum.saturating_add(row.reclaimable_bytes)
                        })
                });
                format!("{title}  ·  {}", size(bytes))
            })
            .text_size(scaled_font(14.))
            .text_wrap(true)
            .font_weight(600),
        )
        .disabled_when(move || busy.get() || mask.with(|items| !items.iter().any(|v| *v)))
        .on_click(move || {
            let ui = &exec.cleanup;
            if ui.is_open()
                || exec.running.with_untracked(|busy| *busy)
                || !ui.on_junk_page()
                || scope != Scope::current(&exec)
            {
                return;
            }
            let plan = ui
                .selection
                .with_untracked(|v| Review::selected(scope.clone(), inventory.clone(), v));
            if let Some(plan) = plan.filter(|p| p.is_current(&exec)) {
                ui.offset.set(0.);
                ui.state.borrow_mut().review = Some(Rc::new(plan));
                ui.redraw();
            } else {
                exec.status.set(message.clone());
            }
        })
}

fn label(s: impl Into<String>, points: f64, ink: u32) -> View {
    text(s.into())
        .text_color(rgb(ink))
        .text_size(scaled_font(points))
        .text_wrap(true)
}

fn dialog(cx: &Context, exec: &Rc<DesktopExec>, plan: Rc<Review>, language: &str) -> View {
    let ui = exec.cleanup.clone();
    let approval = plan.clone();
    let worker = exec.clone();
    let lang = language.to_owned();
    review_panel(
        cx,
        &plan,
        language,
        ui.offset.clone(),
        {
            let plan = plan.clone();
            move || {
                ui.take_review(&plan);
            }
        },
        move || worker.cleanup.begin(&worker, approval.clone(), &lang),
    )
}

fn compact() -> Query {
    Query::new().max_w(scaled_font(544.))
}

/// ZGX only sends page keys to an unfocused scroll region by default. A
/// keyboard user must be able to inspect every path in a trapped modal.
fn review_scroll(offset: Signal<f32>) -> View {
    use zgx::input::Key;
    let host = crate::precision::ViewRef::default();
    let mounted = host.clone();
    scroll(offset.clone())
        .overscroll_contain()
        .on_mount(move |node| *mounted.borrow_mut() = Some(node))
        .on_event(move |event| {
            let InputEvent::KeyDown { key, modifiers, .. } = &event.event else {
                return;
            };
            if modifiers.control || modifiers.meta || modifiers.alt || event.default_prevented() {
                return;
            }
            let handle = host.borrow();
            let Some(node) = handle.as_ref() else { return };
            let Some((current, limit)) = node.scroll_extent() else {
                return;
            };
            let page = node.window_bounds().map_or(72., |r| r.height * 0.875);
            let target = match key {
                Key::ArrowDown => current + 40.,
                Key::ArrowUp => current - 40.,
                Key::PageDown => current + page,
                Key::PageUp => current - page,
                Key::Home => 0.,
                Key::End => limit,
                _ => return,
            };
            offset.set(target.clamp(0., limit));
            event.prevent_default();
            event.stop_propagation();
        })
}

/// Keep the immutable file snapshot in its own focusable scroll region.
/// The same consent buttons stay mounted across resize, text scaling and
/// sidebar changes; only their flex direction and the summary placement vary.
fn review_panel(
    cx: &Context,
    plan: &Review,
    language: &str,
    offset: Signal<f32>,
    dismiss: impl Fn() + Clone + 'static,
    approve: impl Fn() + 'static,
) -> View {
    let c = colors();
    let title = copy(language, "Review cleanup", "Bereinigung prüfen");
    let count = plan.rows.len();
    let wide = Query::new()
        .min_w(scaled_font(732.).max(732.))
        .min_h(scaled_font(392.).max(392.));
    let close = copy(language, "Close", "Schließen");
    let header = row()
        .w_full()
        .min_h(40.)
        .shrink_0()
        .items_center()
        .gap(space::GROUP)
        .child(icon("trash-2", c.accent, 25.))
        .child(
            heading(title, 24.)
                .text_wrap(true)
                .grow()
                .min_w(0.)
                .when_container(compact(), |s| s.text_size(scaled_font(20.))),
        )
        .child(
            button()
                .id("cleanup-close")
                .size(36., 36.)
                .shrink_0()
                .p(0.)
                .border(0.)
                .rounded(space::RELATED)
                .bg(rgb(c.sidebar))
                .items_center()
                .justify_center()
                .accessible_label(close)
                .hover(move |s| s.bg(rgb(c.hover)))
                .focus(move |s| s.outline(2., rgb(c.accent)).outline_offset(-2.))
                .child(icon("x", c.secondary, 20.))
                .on_click(dismiss.clone())
                .tooltip(close),
        );

    let excluded = || {
        row()
            .w_full()
            .gap(space::RELATED)
            .child(icon("shield-check", c.safe, 17.))
            .child(
                label(
                    copy(
                        language,
                        "Protected and unselected files are excluded.",
                        "Geschützte und nicht ausgewählte Dateien sind ausgeschlossen.",
                    ),
                    13.,
                    c.secondary,
                )
                .grow()
                .flex_basis(0.)
                .min_w(0.),
            )
    };
    let consequence = || {
        label(
            copy(
                language,
                "Files move to the backup vault or Recycle Bin and may still use disk space.",
                "Dateien kommen in den Sicherungsspeicher oder Papierkorb und können weiter Platz belegen.",
            ),
            14.,
            c.secondary,
        )
        .w_full()
    };
    let mut intro = column()
        .w_full()
        .gap(space::RELATED)
        .child(consequence().when_container(wide, |s| s.hidden()))
        .child(excluded().when_container(wide, |s| s.hidden()));
    if plan.scan.truncated || plan.scan.issue_count > 0 {
        intro = intro.child(label(
            copy(
                language,
                "Partial scan. Only the listed files are included.",
                "Unvollständiger Scan. Nur die aufgeführten Dateien sind enthalten.",
            ),
            13.,
            c.caution,
        ));
    } else {
        intro = intro.when_container(wide, |s| s.hidden());
    }
    let mut list = column().w_full().shrink_0();
    for &index in &plan.rows {
        let file = &plan.scan.rows[index];
        let (directory, name) = file
            .path
            .rsplit_once(['/', '\\'])
            .unwrap_or(("", &file.path));
        list = list
            .child(
                row()
                    .min_h(72.)
                    .shrink_0()
                    .py(space::RELATED)
                    .w_full()
                    .items_center()
                    .gap(space::GROUP)
                    .child(ui::file_icon(index).when_container(compact(), |s| s.hidden()))
                    .child(
                        column()
                            .grow()
                            .flex_basis(0.)
                            .min_w(0.)
                            .gap(space::TIGHT)
                            .child(label(name, 15., c.primary).w_full().font_weight(500))
                            .child(label(directory, 13., c.muted).w_full()),
                    )
                    .child(label(size(file.reclaimable_bytes), 14., c.primary).shrink_0())
                    .tooltip(file.path.clone()),
            )
            .child(rule());
    }

    let files = review_scroll(offset)
        .id("cleanup-review-files")
        .focusable(true)
        .accessible_label(copy(language, "Selected files", "Ausgewählte Dateien"))
        .focus(move |s| s.outline(2., rgb(c.accent)).outline_offset(-2.))
        .min_h(0.)
        .min_w(0.)
        .grow()
        .flex_basis(0.)
        .scrollbar(true)
        .scrollbar_style(crate::precision::rail())
        .child(
            column()
                .w_full()
                .shrink_0()
                .px(space::RELATED)
                .child(intro.pb(space::PANEL))
                .child(rule())
                .child(list),
        );
    let noun = if count == 1 {
        copy(language, "file", "Datei")
    } else {
        copy(language, "files", "Dateien")
    };
    let confirm = copy(
        language,
        &format!("Clean {count} {noun}"),
        &format!("{count} {noun} bereinigen"),
    )
    .to_owned();
    let total = size(plan.bytes);
    let summary = column()
        .min_w(0.)
        .gap(space::TIGHT)
        .child(label(format!("{count} {noun}"), 14., c.secondary).font_weight(500))
        .child(
            heading(total, 22.)
                .text_wrap(true)
                .when_container(compact(), |s| s.text_size(scaled_font(15.))),
        )
        .when_container(wide, |s| s.w_full());
    let cancel = action(copy(language, "Cancel", "Abbrechen"))
        .id("cleanup-cancel")
        .min_h(44.)
        .px(space::GROUP)
        .shrink_0()
        .when_container(wide, |s| s.w_full())
        .on_click(dismiss.clone());
    let clean = crate::precision::danger_control(&confirm)
        .id("cleanup-confirm")
        .min_h(44.)
        .px(space::GROUP)
        .shrink_0()
        .when_container(wide, |s| s.w_full())
        .child(icon("trash-2", c.on_accent(), 17.).when_container(compact(), |s| s.hidden()))
        .child(
            text(confirm)
                .text_size(scaled_font(14.))
                .font_weight(600)
                .when_container(compact(), |s| s.hidden()),
        )
        .child(
            text(copy(language, "Clean", "Bereinigen"))
                .text_size(scaled_font(14.))
                .font_weight(600)
                .hidden()
                .when_container(compact(), |s| s.flex()),
        )
        .on_event(|cx| {
            if matches!(&cx.event, InputEvent::KeyDown { repeat: true, .. }) {
                cx.prevent_default();
                cx.stop_propagation();
            }
        })
        .on_click(approve);
    let actions = row()
        .id("cleanup-review-actions")
        .shrink_0()
        .gap(space::RELATED)
        .items_center()
        .when_container(wide, |s| s.flex_col().w_full())
        .child(cancel)
        .child(clean);
    let rail = row()
        .id("cleanup-review-summary")
        .items_center()
        .shrink_0()
        .gap(space::RELATED)
        .bg(rgb(c.surface))
        .rounded(space::GROUP)
        .p(space::GROUP)
        .when_container(wide, |s| {
            s.flex_col()
                .w(scaled_font(276.).max(276.))
                .p(space::SECTION)
                .gap(space::PANEL)
                .items_start()
        })
        .child(summary)
        .child(rule().hidden().when_container(wide, |s| s.flex()))
        .child(consequence().hidden().when_container(wide, |s| s.flex()))
        .child(excluded().hidden().when_container(wide, |s| s.flex()))
        .child(div().grow().flex_basis(0.))
        .child(actions);
    let width = scaled_font(952.).clamp(952., 1568.);
    let panel = modal(title, cx.state(true))
        .id("cleanup-review")
        .dismiss_on_backdrop(false)
        .autofocus(false)
        .on_dismiss(dismiss)
        .w(width)
        .h(scaled_font(
            460. + 72. * count.saturating_sub(4).min(3) as f64,
        ))
        .max_w_percent(94.)
        .max_h_percent(94.)
        .p(0.)
        .gap(0.)
        .rounded(space::PANEL)
        .overflow_hidden()
        .bg(rgb(c.sidebar))
        .border(1.)
        .border_color(rgb(c.border))
        .child(
            column()
                .w_full()
                .h_full()
                .container()
                .p(space::PANEL)
                .gap(space::GROUP)
                .child(header)
                .child(
                    column()
                        .w_full()
                        .min_h(0.)
                        .grow()
                        .flex_basis(0.)
                        .gap(space::PANEL)
                        .when_container(wide, |s| s.flex_row())
                        .child(files)
                        .child(rail),
                ),
        );
    motion::dialog(crate::precision::clear_caption(cx, panel, width))
}

fn completed(exec: &Rc<DesktopExec>, done: &Completion, language: &str) -> View {
    let c = colors();
    let receipt = &done.receipt;
    let Totals {
        moved,
        recycled,
        absent: missing,
        failed,
        not_completed,
        bytes,
    } = done.totals;
    let protected = done.protected;
    let complete = !done.partial
        && !receipt.interrupted
        && missing == 0
        && failed == 0
        && not_completed == 0
        && moved > 0;
    let (glyph, tone, title, id) = if complete {
        (
            "circle-check",
            c.safe,
            copy(language, "Cleanup complete", "Bereinigung abgeschlossen"),
            "cleanup-complete",
        )
    } else {
        (
            "shield-alert",
            c.caution,
            copy(language, "Cleanup report", "Bereinigungsbericht"),
            "cleanup-receipt",
        )
    };
    let report_label = copy(language, "Moved", "Verschoben").to_owned();
    let (sizes, tiles, ticket) = (done.sizes.clone(), done.tiles.clone(), done.ticket.clone());
    let plot = ui::instrument(656., move |diameter| {
        motion::receipt_platter(
            diameter,
            sizes.clone(),
            tiles.clone(),
            bytes,
            &report_label,
            complete,
            ticket.clone(),
        )
    });
    let row_count = |glyph: &str, name: &str, count: usize| {
        row()
            .w_full()
            .items_center()
            .gap(space::RELATED)
            .child(icon(glyph, c.secondary, 17.))
            .child(label(name, 14., c.primary).grow().min_w(0.))
            .child(label(count.to_string(), 14., c.secondary))
    };
    let legend = column()
        .w_full()
        .gap(space::RELATED)
        .child(row_count(
            "archive-restore",
            copy(language, "Backup vault", "Sicherungsspeicher"),
            moved - recycled,
        ))
        .child(rule())
        .child(row_count(
            "trash-2",
            copy(language, "Recycle Bin", "Papierkorb"),
            recycled,
        ));
    let count = if moved == 1 {
        copy(language, "1 file moved", "1 Datei verschoben").to_owned()
    } else {
        copy(
            language,
            &format!("{moved} files moved"),
            &format!("{moved} Dateien verschoben"),
        )
        .to_owned()
    };
    let summary = if moved == 0 {
        copy(
            language,
            "No files were moved.",
            "Keine Dateien wurden verschoben.",
        )
        .to_owned()
    } else {
        format!(
            "{count} ({}). {}",
            size(bytes),
            copy(
                language,
                "Recovery copies may still use disk space.",
                "Sicherungen können weiterhin Speicherplatz belegen."
            )
        )
    };
    let mut details = ui::split_body()
        .min_h(556.)
        .justify_center()
        .px(space::PAGE)
        .gap(space::SECTION)
        .when_container(Query::new().max_w(scaled_font(1072.)), |s| {
            s.min_h(0.).px(0.)
        })
        .child(icon(glyph, tone, 44.))
        .child(motion::route_label(
            heading(title, 32.)
                .id(id)
                .text_wrap(true)
                .role(Role::Status),
        ))
        .child(label(summary, 16., c.secondary).w_full());
    if done.partial {
        details = details.child(label(
            copy(
                language,
                "The scan was incomplete. Only reviewed files were included.",
                "Der Scan war unvollständig. Nur geprüfte Dateien wurden berücksichtigt.",
            ),
            14.,
            c.caution,
        ));
    }
    if missing > 0 {
        details = details.child(label(
            copy(
                language,
                &format!("Already absent: {missing}. Not counted as moved."),
                &format!("Bereits fehlend: {missing}. Nicht als verschoben gezählt."),
            ),
            14.,
            c.caution,
        ));
    }
    if failed + not_completed > 0 || receipt.interrupted {
        let rest = copy(
            language, &format!("{failed} failed · {not_completed} not completed. Check Operation History."),
            &format!("{failed} fehlgeschlagen · {not_completed} nicht abgeschlossen. Prüfen Sie den Vorgangsverlauf."),
        ).to_owned();
        details = details.child(label(rest, 14., c.caution).text_wrap(true));
        if let Some(warning) = &receipt.warning {
            details = details.child(label(warning, 14., c.caution).text_wrap(true));
        }
    }
    let excluded = copy(
        language,
        &format!("Excluded during scan: {protected}"),
        &format!("Beim Scan ausgeschlossen: {protected}"),
    )
    .to_owned();
    let protected_row = row()
        .min_h(76.)
        .w_full()
        .items_center()
        .gap(space::PANEL)
        .when_container(Query::new().max_w(scaled_font(500.)), |s| {
            s.flex_wrap().gap(space::RELATED)
        })
        .child(
            row()
                .size(40., 40.)
                .shrink_0()
                .rounded(10.)
                .items_center()
                .justify_center()
                .bg(rgb(c.caution_soft))
                .child(icon("file-text", c.caution, 20.)),
        )
        .child(
            column()
                .grow()
                .min_w(0.)
                .gap(space::TIGHT)
                .child(
                    label(
                        copy(language, "Personal documents", "Persönliche Dokumente"),
                        15.,
                        c.primary,
                    )
                    .font_weight(500),
                )
                .child(label(excluded, 13., c.secondary)),
        )
        .child(
            row()
                .min_h(26.)
                .items_center()
                .gap(space::TIGHT)
                .px(space::RELATED)
                .rounded(8.)
                .bg(rgb(c.caution_soft))
                .child(icon("lock-keyhole", c.caution, 14.))
                .child(label(
                    copy(language, "Protected", "Geschützt"),
                    12.,
                    c.caution,
                )),
        );
    details = details.child(rule()).child(protected_row).child(rule());
    let record = copy(language, "Cleanup recorded", "Bereinigung protokolliert");
    let body = row()
        .grow()
        .min_w(0.)
        .items_center()
        .gap(space::PANEL)
        .child(icon(
            if complete { "shield-check" } else { glyph },
            tone,
            24.,
        ))
        .child(
            column()
                .grow()
                .min_w(0.)
                .gap(space::TIGHT)
                .child(heading(record, 17.).text_wrap(true))
                .child(label(
                    copy(
                        language,
                        &format!(
                            "{count}   ·   {protected} protected   ·   {missing} already absent"
                        ),
                        &format!("{count}   ·   {protected} geschützt   ·   {missing} fehlend"),
                    ),
                    13.,
                    c.secondary,
                )),
        );
    let state = exec.cleanup.clone();
    let actions = if state.history_available {
        ui::icon_action(
            "history",
            copy(
                language,
                "View operation history",
                "Vorgangsverlauf anzeigen",
            ),
            true,
        )
        .id("cleanup-history")
        .min_h(46.)
        .on_click(move || {
            if !state.on_junk_page() {
                return;
            }
            state.clear_receipt();
            state.query.set(String::new());
            state.route.set(DesktopModule::OperationHistory);
        })
    } else {
        action(copy(language, "Back to files", "Zurück zu Dateien"))
            .id("cleanup-back")
            .min_h(46.)
            .on_click(move || state.clear_receipt())
    };
    let subtitle = if failed > 0 || not_completed > 0 || receipt.interrupted {
        copy(
            language,
            "Cleanup incomplete. Review the recorded results.",
            "Bereinigung unvollständig. Prüfen Sie die protokollierten Ergebnisse.",
        )
    } else {
        copy(
            language,
            "Review temporary files before cleaning your drive.",
            "Prüfen Sie temporäre Dateien vor der Bereinigung.",
        )
    };
    ui::page(
        copy(language, "Junk Files", "Junk-Dateien"),
        subtitle,
        Some(ui::junk_header_tools(&Some(exec.clone()), language)),
        exec.cleanup.offset.clone(),
        ui::sweep_workspace(
            ui::sector_card(plot, legend),
            details,
            ui::cleanup_footer(body, actions),
        ),
    )
}

#[cfg(test)]
mod tests {
    use super::*;
    use wcleaner_core::{CandidateAssessment, CandidateDisposition};

    fn scan() -> Rc<JunkInventory> {
        let mut scan = JunkInventory {
            target_seed: "fixture".into(),
            ..Default::default()
        };
        for name in ["cache.tmp", "one.tmp", "two.tmp", "draft.pdf", "notes.tmp"] {
            let path = format!(r"C:\Temp\{name}");
            scan.rows.push(wcleaner_scanner::FileCandidate {
                path: path.clone(),
                is_link: false,
                is_directory: false,
                logical_bytes: 10,
                reclaimable_bytes: 10,
                assessment: CandidateAssessment {
                    disposition: CandidateDisposition::Candidate,
                    reasons: vec![],
                },
                modified_unix_seconds: None,
            });
            if name != "notes.tmp" {
                scan.automatic_targets.push(CleanupTarget::File { path });
            }
        }
        scan.automatic_targets.reverse();
        Rc::new(scan)
    }

    fn scope() -> Scope {
        Scope {
            revision: 7,
            query: String::new(),
        }
    }

    #[test]
    fn long_review_keeps_consent_outside_the_scroller_across_resizes() {
        use std::cell::Cell;
        use zgx::{
            input::{Key, Modifiers},
            widgets::Ui,
        };

        let mut scan = scan();
        let data = Rc::make_mut(&mut scan);
        let sample = data.rows[0].clone();
        data.rows.clear();
        data.automatic_targets.clear();
        for i in 0..199 {
            let path = format!(r"C:\Temp\cache-{i}.tmp");
            data.rows.push(wcleaner_scanner::FileCandidate {
                path: path.clone(),
                ..sample.clone()
            });
            data.automatic_targets.push(CleanupTarget::File { path });
        }
        let plan = Review::selected(scope(), scan, &[true; 199]).unwrap();
        let mut ui = Ui::new(1114., 768.);
        let viewport = ui.signal((1114., 768.));
        let offset = ui.signal(0.);
        let scroll = offset.clone();
        let approved = Rc::new(Cell::new(false));
        let clicked = approved.clone();
        let tree = ui.mount(provide(
            crate::precision::Viewport(viewport.clone()),
            component(move |cx| {
                review_panel(cx, &plan, "en", scroll, || {}, move || clicked.set(true))
            }),
        ));
        let settle = |ui: &Ui| {
            for _ in 0..4 {
                ui.prepare_frame();
                ui.scene.borrow_mut().flush();
            }
        };
        let key = |ui: &mut Ui, key, repeat| {
            ui.dispatch(InputEvent::KeyDown {
                key,
                repeat,
                modifiers: Modifiers::default(),
            });
            settle(ui);
        };
        let rect = |ui: &Ui, name: &str| {
            let id = tree.find(name).unwrap();
            let scene = ui.scene.borrow();
            let visible = scene.visible_bounds(id).unwrap();
            let full = scene.bounds(id);
            assert!((visible.width - full.width).abs() < 1.);
            assert!((visible.height - full.height).abs() < 1.);
            visible
        };
        settle(&ui);
        key(&mut ui, Key::Enter, false);
        assert!(!approved.get());
        let confirm = tree.find("cleanup-confirm").unwrap();
        let files = tree.find("cleanup-review-files").unwrap();
        ui.input.focus(&ui.scene, Some(files));
        for (w, h) in [(1114., 768.), (640., 480.), (3440., 1440.)] {
            ui.scene.borrow_mut().resize(w, h);
            viewport.set((w, h));
            settle(&ui);
            assert_eq!(ui.input.focused(), Some(files));
            let list = rect(&ui, "cleanup-review-files");
            let action = rect(&ui, "cleanup-confirm");
            let cancel = rect(&ui, "cleanup-cancel");
            assert!(action.width > 72. && action.height >= 40. && cancel.height >= 40.);
            if w < 800. {
                assert!(action.y >= list.y + list.height);
                assert!(action.x >= cancel.x + cancel.width);
            } else {
                assert!(action.x >= list.x + list.width);
            }
            key(&mut ui, Key::End, false);
            assert!(offset.get() > h);
            assert_eq!(action, rect(&ui, "cleanup-confirm"));
            key(&mut ui, Key::Home, false);
            assert_eq!(offset.get(), 0.);
            assert!(!approved.get());
        }
        ui.input.focus(&ui.scene, Some(confirm));
        key(&mut ui, Key::Enter, true);
        assert!(!approved.get());
        key(&mut ui, Key::Enter, false);
        assert!(approved.get());
    }

    #[test]
    fn consent_targets_only_checked_eligible_visible_files_in_review_order() {
        let scan = scan();
        let mask = [false, true, true, false, false];
        let review = Review::selected(scope(), scan.clone(), &mask).unwrap();
        assert_eq!(review.bytes, 20);
        assert_eq!(
            review.targets(),
            vec![
                scan.automatic_targets[2].clone(),
                scan.automatic_targets[1].clone()
            ]
        );
        let filtered = Scope {
            query: "ONE".into(),
            ..scope()
        };
        assert!(Review::selected(filtered.clone(), scan.clone(), &mask).is_none());
        let one = Review::selected(filtered, scan, &[false, true, false, false, false]).unwrap();
        assert_eq!(
            one.targets(),
            vec![CleanupTarget::File {
                path: r"C:\Temp\one.tmp".into()
            }]
        );
    }

    #[test]
    fn ineligible_or_misaligned_masks_cannot_grant_partial_consent() {
        let mut scan = scan();
        for mask in [
            &[true][..],
            &[false; 5],
            &[true, false, false, true, false],
            &[true, false, false, false, true],
        ] {
            assert!(Review::selected(scope(), scan.clone(), mask).is_none());
        }
        let pair = [true, true, false, false, false];
        Rc::make_mut(&mut scan).rows[0].reclaimable_bytes = u64::MAX;
        assert!(Review::selected(scope(), scan.clone(), &pair).is_none());
        Rc::make_mut(&mut scan).rows[0].reclaimable_bytes = 10;
        let duplicate = scan.rows[0].path.to_uppercase();
        Rc::make_mut(&mut scan).rows[2].path = duplicate;
        assert!(Review::selected(scope(), scan, &pair).is_none());
    }

    #[test]
    fn receipt_suppresses_only_its_own_status_and_never_a_warning() {
        let runtime = zgx::reactive::Runtime::new();
        let ui = CleanupUi::new(
            runtime.signal(0),
            runtime.signal(0.),
            runtime.signal(vec![]),
            runtime.signal(DesktopModule::JunkFiles),
            runtime.signal("Tmp".to_owned()),
            true,
        );
        let data = DesktopData {
            revision: scope().revision,
            junk_inventory: scan(),
            ..DesktopData::empty()
        };
        let review = Review::selected(
            Scope {
                query: "tmp".into(),
                ..scope()
            },
            data.junk_inventory.clone(),
            &[true, false, false, false, false],
        )
        .unwrap();
        let done = Completion::new(
            &review,
            Receipt {
                outcomes: vec![Outcome::Vault(42)],
                ..Receipt::default()
            },
            "1 item processed".into(),
        )
        .unwrap();
        ui.state.borrow_mut().receipt = Some(Rc::new(done));
        ui.query.set("tMP".into());
        ui.invalidate(&data);
        assert!(ui.shows_status("1 item processed", "en"));
        assert!(!ui.shows_status("1 item processed; refresh failed", "en"));
        ui.query.set("different".into());
        ui.invalidate(&data);
        assert!(ui.state.borrow().receipt.is_none());
    }

    #[test]
    fn invalidated_or_replaced_portals_cannot_approve_an_identical_plan() {
        let runtime = zgx::reactive::Runtime::new();
        let mask = vec![true, false, false, false, false];
        let ui = CleanupUi::new(
            runtime.signal(0),
            runtime.signal(0.),
            runtime.signal(mask.clone()),
            runtime.signal(DesktopModule::JunkFiles),
            runtime.signal(String::new()),
            true,
        );
        let scan = scan();
        let old = Rc::new(Review::selected(scope(), scan.clone(), &mask).unwrap());
        let fresh = Rc::new(Review::selected(scope(), scan, &mask).unwrap());
        ui.state.borrow_mut().review = Some(old.clone());
        ui.invalidate(&DesktopData::empty());
        assert!(!ui.take_review(&old));
        ui.state.borrow_mut().review = Some(fresh.clone());
        assert!(!ui.take_review(&old));
        assert!(ui.is_open());
        assert!(ui.take_review(&fresh));
        assert!(!ui.take_review(&fresh));
    }

    #[test]
    fn dust_keeps_original_nonselected_and_failed_sectors() {
        let review = Review::selected(scope(), scan(), &[true, false, true, false, false]).unwrap();
        let title = "reported".into();
        let bad = Receipt {
            outcomes: vec![Outcome::Vault(10)],
            ..Receipt::default()
        };
        assert!(Completion::new(&review, bad, title).is_none());
        let done = Completion::new(
            &review,
            Receipt {
                outcomes: vec![Outcome::Vault(9), Outcome::Failed],
                ..Receipt::default()
            },
            "reported partial".into(),
        )
        .unwrap();
        assert_eq!(*done.sizes, vec![10, 10, 10, 0, 0]);
        assert!(matches!(done.tiles[0], motion::ReceiptTile::Removed));
        assert!(matches!(done.tiles[1], motion::ReceiptTile::Inactive));
        assert!(matches!(done.tiles[2], motion::ReceiptTile::Unchanged));
        assert_eq!(done.totals.moved, 1);
        assert_eq!(done.totals.bytes, 9); // outcome, not the old preview amount
        assert_eq!(done.totals.failed, 1);
    }

    #[test]
    fn cancelled_and_retired_actions_cannot_publish_a_receipt_on_return() {
        let runtime = zgx::reactive::Runtime::new();
        let scan = scan();
        let data = DesktopData {
            revision: scope().revision,
            junk_inventory: scan.clone(),
            ..DesktopData::empty()
        };
        let route = runtime.signal(DesktopModule::JunkFiles);
        let query = runtime.signal(String::new());
        let ui = CleanupUi::new(
            runtime.signal(0),
            runtime.signal(0.),
            runtime.signal(vec![true, false, false, false, false]),
            route.clone(),
            query.clone(),
            true,
        );
        let make = || {
            Rc::new(
                Review::selected(scope(), scan.clone(), &[true, false, false, false, false])
                    .unwrap(),
            )
        };
        let a = make();
        ui.state.borrow_mut().pending = Some(a.clone());
        ui.clear_receipt();
        assert!(!ui.take_pending(&a));
        let b = make();
        ui.state.borrow_mut().pending = Some(b.clone());
        route.set(DesktopModule::Programs);
        ui.invalidate(&data);
        route.set(DesktopModule::JunkFiles);
        ui.invalidate(&data);
        assert!(!ui.take_pending(&b));
        let c = make();
        ui.state.borrow_mut().pending = Some(c.clone());
        query.set("other".into());
        ui.invalidate(&data);
        query.set(String::new());
        ui.invalidate(&data);
        assert!(!ui.take_pending(&c));
        let d = make();
        ui.state.borrow_mut().pending = Some(d.clone());
        assert!(ui.take_pending(&d));
        assert!(!ui.take_pending(&d));
    }
}
