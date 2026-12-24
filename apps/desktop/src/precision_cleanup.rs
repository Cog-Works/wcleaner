//! Junk Files is a review flow, not a select-and-delete shortcut: choose,
//! approve, delete. Consent belongs to one immutable snapshot; a fresh inventory
//! or changed mask cannot silently broaden it, and approving deletes nothing.
//! Deleted files have no backup, so a file that changed after the review stays. A
//! receipt is delivered only by the typed job.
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
    precision::{Action, bar_button, colors, heading, icon, phrase as copy, rule, space},
    precision_modules::{self as ui, junk_selection, size},
    programs::bulk::{START_PAUSE, ignore_held_keys, steps},
};
use std::{cell::RefCell, collections::BTreeSet, rc::Rc, time::Instant};
use wcleaner_core::{CleanupTarget, is_protected_user_document_name, stable_hex_digest};
use zgx::{compose::prelude::*, input::InputEvent, reactive::Signal, semantics::Role};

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

    /// The host refreshes once after each job, and a refresh publishes twice:
    /// programs first, then everything else. A receipt stays up through both.
    /// A manual rescan clears it explicitly.
    fn outlasts(&self, now: &Self) -> bool {
        self.query == now.query && now.revision <= self.revision.saturating_add(2)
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
            .map(|i| {
                let file = &self.scan.rows[*i];
                CleanupTarget::JunkFile {
                    path: file.path.clone(),
                    size_bytes: file.logical_bytes,
                    modified_unix_seconds: file.modified_unix_seconds,
                }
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
    /// Consent to `review`, and when it was given. It starts nothing.
    approved: Option<Instant>,
    pending: Option<Rc<Review>>,
    receipt: Option<Rc<Completion>>,
    /// Files the last cleanup couldn't delete. They start unticked until the
    /// person rescans, so the same failure isn't offered as the next step.
    stuck: BTreeSet<String>,
}

struct Completion {
    scope: Scope,
    receipt: Receipt,
    totals: Totals,
    ticket: motion::DustTicket,
    sizes: Rc<Vec<u64>>,
    kinds: Rc<Vec<usize>>,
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
                Outcome::Deleted(_) => motion::ReceiptTile::Removed,
                Outcome::Failed | Outcome::NotCompleted => motion::ReceiptTile::Unchanged,
                Outcome::Absent => motion::ReceiptTile::Inactive,
            };
        }
        Some(Self {
            scope: review.scope.clone(),
            ticket: motion::DustTicket::new(!receipt.interrupted && totals.deleted > 0),
            receipt,
            totals,
            sizes: Rc::new(sizes),
            kinds: Rc::new(kinds_of(&review.scan)),
            tiles: Rc::new(tiles),
            status,
            protected: review.scan.protected_documents_excluded,
            partial: review.scan.truncated || review.scan.issue_count > 0,
        })
    }
}

fn kinds_of(scan: &JunkInventory) -> Vec<usize> {
    scan.rows
        .iter()
        .map(|file| ui::file_kind(&file.path))
        .collect()
}

#[derive(Clone)]
pub(super) struct CleanupUi {
    pub(crate) revision: Signal<u64>,
    pub(crate) selection: Signal<Vec<bool>>,
    route: Signal<DesktopModule>,
    pub(crate) query: Signal<String>,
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

    fn leave_for(&self, module: DesktopModule) {
        if !self.on_junk_page() {
            return;
        }
        self.clear_receipt();
        self.query.set(String::new());
        self.route.set(module);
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
            let away = !self.on_junk_page();
            let query = self.search();
            let stale = |job: &Rc<Review>| {
                away || query != job.scope.query
                    || data.revision != job.scope.revision
                    || !Rc::ptr_eq(&data.junk_inventory, &job.scan)
            };
            let cleared = state.review.as_ref().is_some_and(stale);
            if cleared {
                state.review = None;
                state.approved = None;
            }
            if state.pending.as_ref().is_some_and(stale) {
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
            // deletion. A late callback may not restart the effect.
            let working = state.pending.take().is_some();
            state.receipt.take().is_some() || working
        };
        if removed {
            self.redraw();
        }
    }

    /// A rescan the person asked for: they may have closed the app that kept
    /// a file open, so every file is offered again.
    pub(crate) fn rescan(&self) {
        self.state.borrow_mut().stuck.clear();
        self.clear_receipt();
    }

    fn remember_stuck(&self, review: &Review, receipt: &Receipt) {
        self.state.borrow_mut().stuck = review
            .rows
            .iter()
            .zip(&receipt.outcomes)
            .filter(|(_, outcome)| **outcome == Outcome::Failed)
            .map(|(&index, _)| review.scan.rows[index].path.clone())
            .collect();
    }

    fn initial_selection(&self, scan: &JunkInventory, query: &str) -> Vec<bool> {
        let mut mask = junk_selection(scan, query);
        let state = self.state.borrow();
        for (checked, file) in mask.iter_mut().zip(&scan.rows) {
            *checked &= !state.stuck.contains(&file.path);
        }
        mask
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
        // click on a retired button from consuming a later, identical review.
        let mut state = self.state.borrow_mut();
        if !state.review.as_ref().is_some_and(|r| Rc::ptr_eq(r, review)) {
            return false;
        }
        state.review = None;
        state.approved = None;
        drop(state);
        self.redraw();
        true
    }

    /// Leaves the review without changing the selection.
    fn close_review(&self) -> bool {
        let review = self.state.borrow().review.clone();
        review.is_some_and(|review| self.take_review(&review))
    }

    fn approve(&self) -> bool {
        {
            let mut state = self.state.borrow_mut();
            if state.review.is_none() || state.approved.is_some() {
                return false;
            }
            state.approved = Some(zgx::clock::now());
        }
        self.redraw();
        true
    }

    /// The approved snapshot, once a double click can no longer reach here.
    fn cleared_to_start(&self, now: Instant) -> Option<Rc<Review>> {
        let state = self.state.borrow();
        let at = state.approved?;
        (now.saturating_duration_since(at) >= START_PAUSE)
            .then(|| state.review.clone())
            .flatten()
    }

    fn begin(&self, exec: &DesktopExec, language: &str) {
        let Some(review) = self.cleared_to_start(zgx::clock::now()) else {
            return;
        };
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
                ui.remember_stuck(&review, &receipt);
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
    exec: Option<&Rc<DesktopExec>>,
    language: &str,
    files: impl FnOnce() -> View,
) -> View {
    let Some(exec) = exec else { return files() };
    let ui = &exec.cleanup;
    let scope = Scope::current(exec);
    let (review, approved, completion) = {
        let mut state = ui.state.borrow_mut();
        if state.selection_scope.as_ref() != Some(&scope) {
            state.selection_scope = Some(scope.clone());
            state.review = None;
            state.approved = None;
            drop(state);
            let mask = exec
                .data
                .with_untracked(|data| ui.initial_selection(&data.junk_inventory, &scope.query));
            ui.selection.set(mask);
            state = ui.state.borrow_mut();
        }
        if state
            .receipt
            .as_ref()
            .is_some_and(|done| !done.scope.outlasts(&scope))
        {
            state.receipt = None;
        }
        let working = state.pending.is_some();
        let shown = state.review.clone().or_else(|| state.pending.clone());
        (
            shown,
            working || state.approved.is_some(),
            state.receipt.clone(),
        )
    };
    if let Some(done) = completion {
        return completed(exec, &done, language);
    }
    match review {
        Some(review) => review_page(&review, approved, language, ui.offset.clone()),
        None => files(),
    }
}

/// Freeze the ticked files for review. Nothing is approved yet.
fn open_review(exec: &Rc<DesktopExec>, language: &str) {
    let ui = &exec.cleanup;
    if ui.is_open()
        || ui.state.borrow().receipt.is_some()
        || exec.running.with_untracked(|busy| *busy)
        || !ui.on_junk_page()
    {
        return;
    }
    let scan = exec.data.with_untracked(|data| data.junk_inventory.clone());
    let plan = ui
        .selection
        .with_untracked(|mask| Review::selected(Scope::current(exec), scan, mask))
        .filter(|plan| plan.is_current(exec));
    if let Some(plan) = plan {
        ui.offset.set(0.);
        let mut state = ui.state.borrow_mut();
        state.review = Some(Rc::new(plan));
        state.approved = None;
        drop(state);
        ui.redraw();
    } else {
        exec.status.set(
            copy(
                language,
                "Choose at least one file first.",
                "Wählen Sie zuerst mindestens eine Datei aus.",
            )
            .into(),
        );
    }
}

fn approve(exec: &Rc<DesktopExec>) {
    let current = exec
        .cleanup
        .state
        .borrow()
        .review
        .as_ref()
        .is_some_and(|review| review.is_current(exec));
    if !current || !exec.cleanup.approve() {
        return;
    }
    let ui = exec.cleanup.clone();
    exec.tasks.spawn(async move {
        zgx::timer::sleep(START_PAUSE).await;
        ui.redraw();
    });
}

fn chosen(exec: &DesktopExec) -> (usize, u64) {
    let scan = exec.data.with_untracked(|data| data.junk_inventory.clone());
    exec.cleanup.selection.with_untracked(|mask| {
        mask.iter()
            .zip(&scan.rows)
            .filter(|(checked, _)| **checked)
            .fold((0, 0u64), |(count, bytes), (_, file)| {
                (count + 1, bytes.saturating_add(file.reclaimable_bytes))
            })
    })
}

fn files(count: usize, language: &str) -> String {
    let noun = if count == 1 {
        copy(language, "file", "Datei")
    } else {
        copy(language, "files", "Dateien")
    };
    format!("{count} {noun}")
}

/// What the action bar says and offers for the current step.
pub(crate) fn bar(exec: &Rc<DesktopExec>, language: &str) -> (String, Vec<View>) {
    let t = |en: &'static str, de: &'static str| copy(language, en, de);
    let ui = exec.cleanup.clone();
    let (review, approved, working, receipt) = {
        let state = ui.state.borrow();
        (
            state.review.clone(),
            state.approved.is_some(),
            state.pending.clone(),
            state.receipt.is_some(),
        )
    };
    let back = {
        let ui = ui.clone();
        move || {
            bar_button(t("Back", "Zurück"), &["Esc"], false)
                .id("cleanup-cancel")
                .on_click(move || {
                    ui.close_review();
                })
        }
    };
    if let Some(job) = working {
        let label = t("Deleting files", "Dateien werden gelöscht");
        return (
            format!(
                "{label}: {}, {}",
                files(job.rows.len(), language),
                size(job.bytes)
            ),
            vec![bar_button(label, &[], true).disabled(true)],
        );
    }
    if let Some(review) = review {
        let amount = files(review.rows.len(), language);
        let run = exec.clone();
        if approved {
            let lang = language.to_owned();
            let label = copy(
                language,
                &format!("Delete {amount}"),
                &format!("{amount} löschen"),
            )
            .to_owned();
            let ready = ui.cleared_to_start(zgx::clock::now()).is_some();
            return (
                t(
                    "Approved. Nothing is deleted yet.",
                    "Freigegeben. Es wurde noch nichts gelöscht.",
                )
                .into(),
                vec![
                    back(),
                    bar_button(&label, &["Ctrl", "Enter"], true)
                        .id("cleanup-confirm")
                        .disabled(!ready)
                        .on_event(ignore_held_keys)
                        .on_click(move || run.cleanup.begin(&run, &lang)),
                ],
            );
        }
        let label = copy(
            language,
            &format!("Approve {amount}"),
            &format!("{amount} freigeben"),
        )
        .to_owned();
        return (
            t(
                "Check the list. Nothing is deleted yet.",
                "Prüfen Sie die Liste. Es wurde noch nichts gelöscht.",
            )
            .into(),
            vec![
                back(),
                bar_button(&label, &["Ctrl", "Enter"], true)
                    .id("cleanup-approve")
                    .on_event(ignore_held_keys)
                    .on_click(move || approve(&run)),
            ],
        );
    }
    if receipt {
        let mut buttons = Vec::new();
        if ui.history_available {
            let ui = ui.clone();
            buttons.push(
                bar_button(t("Operation History", "Vorgangsverlauf"), &[], false)
                    .id("cleanup-history")
                    .on_click(move || ui.leave_for(DesktopModule::OperationHistory)),
            );
        }
        buttons.push(
            bar_button(t("Done", "Fertig"), &["Esc"], true)
                .id("cleanup-back")
                .on_click(move || ui.clear_receipt()),
        );
        return (
            t("Cleanup recorded", "Bereinigung protokolliert").into(),
            buttons,
        );
    }
    let (count, bytes) = chosen(exec);
    let mut buttons = Vec::new();
    if count > 0 {
        let mask = ui.selection.clone();
        buttons.push(
            bar_button(t("Clear", "Leeren"), &[], false)
                .id("junk-clear")
                .on_click(move || {
                    mask.update(|items| items.fill(false));
                }),
        );
    }
    let run = exec.clone();
    let busy = exec.running.clone();
    let lang = language.to_owned();
    buttons.push(
        bar_button(
            t("Review cleanup", "Bereinigung prüfen"),
            &["Ctrl", "Enter"],
            true,
        )
        .id("junk-clean")
        .disabled_when(move || count == 0 || busy.get())
        .on_click(move || open_review(&run, &lang)),
    );
    let summary = if count == 0 {
        String::new()
    } else {
        format!(
            "{} {}, {}",
            files(count, language),
            t("selected", "ausgewählt"),
            size(bytes)
        )
    };
    (summary, buttons)
}

pub(crate) fn menu(exec: &Rc<DesktopExec>, language: &str) -> Vec<Action> {
    let t = |en: &'static str, de: &'static str| copy(language, en, de);
    let ui = exec.cleanup.clone();
    let mut menu = Vec::new();
    if ui.is_open() {
        let ui = ui.clone();
        menu.push(
            Action::new(
                "chevron-left",
                t("Back to files", "Zurück zu Dateien"),
                move || {
                    ui.close_review();
                },
            )
            .keys(&["Esc"]),
        );
    } else if ui.state.borrow().receipt.is_none() && chosen(exec).0 > 0 {
        let run = exec.clone();
        let lang = language.to_owned();
        menu.push(
            Action::new(
                "trash-2",
                t("Review cleanup", "Bereinigung prüfen"),
                move || open_review(&run, &lang),
            )
            .keys(&["Ctrl", "Enter"]),
        );
        let mask = ui.selection.clone();
        menu.push(Action::new(
            "x",
            t("Clear selection", "Auswahl löschen"),
            move || {
                mask.update(|items| items.fill(false));
            },
        ));
    }
    let run = exec.clone();
    let lang = language.to_owned();
    menu.push(Action::new(
        "hard-drive",
        t("Open temp folder", "Temp-Ordner öffnen"),
        move || ui::open_temp_folder(&run, &lang),
    ));
    menu
}

/// Keyboard steps of the page. Returns whether the key belonged to it.
pub(crate) fn key(exec: &Rc<DesktopExec>, language: &str, event: &InputEvent) -> bool {
    use zgx::input::Key;
    let InputEvent::KeyDown {
        key,
        modifiers,
        repeat,
    } = event
    else {
        return false;
    };
    if modifiers.alt || modifiers.meta || modifiers.shift {
        return false;
    }
    let ui = &exec.cleanup;
    let (review, approved, receipt) = {
        let state = ui.state.borrow();
        (
            state.review.is_some(),
            state.approved.is_some(),
            state.receipt.is_some(),
        )
    };
    match (modifiers.control, key) {
        (true, Key::Enter) => {
            if *repeat {
            } else if approved {
                ui.begin(exec, language);
            } else if review {
                approve(exec);
            } else {
                open_review(exec, language);
            }
            true
        }
        (false, Key::Escape) if review => !repeat && ui.close_review(),
        (false, Key::Escape) if receipt => {
            if !repeat {
                ui.clear_receipt();
            }
            true
        }
        _ => false,
    }
}

fn label(s: impl Into<String>, points: f64, ink: u32) -> View {
    text(s.into())
        .text_color(rgb(ink))
        .text_size(scaled_font(points))
        .line_height(scaled_font(points * 1.45))
        .text_wrap(true)
}

fn cleanup_steps(at: usize, amount: String, language: &str) -> View {
    let t = |en: &'static str, de: &'static str| copy(language, en, de);
    steps(
        &[
            (t("Choose", "Auswählen"), amount),
            (
                t("Approve", "Freigeben"),
                t(
                    "Only the files in this list",
                    "Nur die Dateien dieser Liste",
                )
                .into(),
            ),
            (
                t("Delete", "Löschen"),
                t("For good, without a backup", "Endgültig, ohne Sicherung").into(),
            ),
        ],
        at,
    )
}

/// The frozen list with every full path. The bar owns the consent buttons, so
/// no path can push them out of the window.
fn review_page(plan: &Review, approved: bool, language: &str, offset: Signal<f32>) -> View {
    let c = colors();
    let kinds = kinds_of(&plan.scan);
    let mut sizes = vec![0; plan.scan.rows.len()];
    let mut mask = vec![false; sizes.len()];
    let mut groups: [(u64, Vec<View>); 4] = Default::default();
    for &index in &plan.rows {
        let file = &plan.scan.rows[index];
        sizes[index] = file.reclaimable_bytes;
        mask[index] = true;
        let (directory, name) = file
            .path
            .rsplit_once(['/', '\\'])
            .unwrap_or(("", &file.path));
        let group = &mut groups[kinds[index]];
        group.0 = group.0.saturating_add(file.reclaimable_bytes);
        group.1.push(
            row()
                .w_full()
                .shrink_0()
                .items_center()
                .gap(space::GROUP)
                .py(space::RELATED)
                .px(space::TIGHT)
                .role(Role::ListItem)
                .child(
                    column()
                        .grow()
                        .flex_basis(0.)
                        .min_w(0.)
                        .child(label(name, 14., c.primary).w_full().font_weight(500))
                        .child(label(directory, 12., c.muted).w_full()),
                )
                .child(label(size(file.reclaimable_bytes), 13., c.primary).shrink_0()),
        );
    }
    let amount = format!("{}, {}", files(plan.rows.len(), language), size(plan.bytes));
    let mut side = column()
        .id("cleanup-review")
        .w_full()
        .gap(space::PANEL)
        .child(cleanup_steps(if approved { 2 } else { 1 }, amount, language))
        .child(label(
            copy(
                language,
                "These files are deleted for good. They don't go to the Recycle Bin and can't be restored.",
                "Diese Dateien werden endgültig gelöscht. Sie kommen nicht in den Papierkorb und lassen sich nicht wiederherstellen.",
            ),
            14.,
            c.caution,
        ))
        .child(label(
            copy(
                language,
                "Protected files, unselected files and files that change after this review stay where they are.",
                "Geschützte, nicht ausgewählte und nach dieser Prüfung geänderte Dateien bleiben unberührt.",
            ),
            13.,
            c.secondary,
        ));
    if plan.scan.truncated || plan.scan.issue_count > 0 {
        side = side.child(label(
            copy(
                language,
                "Partial scan. Only the listed files are included.",
                "Unvollständiger Scan. Nur die aufgeführten Dateien sind enthalten.",
            ),
            13.,
            c.caution,
        ));
    }
    side = side.child(rule());
    for (kind, (bytes, rows)) in groups.into_iter().enumerate() {
        if !rows.is_empty() {
            side = side.child(
                column()
                    .w_full()
                    .role(Role::List)
                    .accessible_label(ui::kind_name(kind, language))
                    .child(ui::kind_heading(kind, rows.len(), bytes, language))
                    .children_vec(rows),
            );
        }
    }
    let caption = if approved {
        copy(language, "Approved", "Freigegeben")
    } else {
        copy(language, "To review", "Zu prüfen")
    }
    .to_owned();
    let ring = component(move |cx| {
        let mask = cx.state(mask);
        ui::fitted(560., move |diameter| {
            motion::platter(
                diameter,
                sizes.clone(),
                kinds.clone(),
                mask.clone(),
                &caption,
                None,
            )
        })
    });
    ui::sweep_workspace(ring, side, offset)
}

fn completed(exec: &Rc<DesktopExec>, done: &Completion, language: &str) -> View {
    let c = colors();
    let receipt = &done.receipt;
    let Totals {
        deleted,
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
        && deleted > 0;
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
    let report_label = copy(language, "Deleted", "Gelöscht").to_owned();
    let (sizes, kinds, tiles, ticket) = (
        done.sizes.clone(),
        done.kinds.clone(),
        done.tiles.clone(),
        done.ticket.clone(),
    );
    let ring = ui::fitted(560., move |diameter| {
        motion::receipt_platter(
            diameter,
            sizes.clone(),
            kinds.clone(),
            tiles.clone(),
            bytes,
            (&report_label, complete),
            ticket.clone(),
        )
    });
    let row_count = |glyph: &str, name: &str, count: usize| {
        row()
            .w_full()
            .min_h(36.)
            .items_center()
            .gap(space::RELATED)
            .child(icon(glyph, c.secondary, 17.))
            .child(label(name, 14., c.primary).grow().min_w(0.))
            .child(label(count.to_string(), 14., c.secondary))
    };
    let summary = if deleted == 0 {
        copy(
            language,
            "No files were deleted.",
            "Es wurden keine Dateien gelöscht.",
        )
        .to_owned()
    } else {
        format!(
            "{} ({}). {}",
            copy(
                language,
                &format!("{} deleted", files(deleted, language)),
                &format!("{} gelöscht", files(deleted, language)),
            ),
            size(bytes),
            copy(
                language,
                "They are gone for good and there is no backup.",
                "Sie sind endgültig gelöscht, es gibt keine Sicherung.",
            )
        )
    };
    let mut details = column()
        .w_full()
        .gap(space::PANEL)
        .child(icon(glyph, tone, 38.))
        .child(motion::route_label(
            heading(title, 28.)
                .id(id)
                .text_wrap(true)
                .role(Role::Status),
        ))
        .child(label(summary, 15., c.secondary).w_full());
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
                &format!("Already absent: {missing}. Not counted as deleted."),
                &format!("Bereits fehlend: {missing}. Nicht als gelöscht gezählt."),
            ),
            14.,
            c.caution,
        ));
    }
    if failed + not_completed > 0 || receipt.interrupted {
        details = details.child(label(
            copy(
                language,
                &format!("{failed} failed, {not_completed} not completed. Check Operation History."),
                &format!("{failed} fehlgeschlagen, {not_completed} nicht abgeschlossen. Prüfen Sie den Vorgangsverlauf."),
            ),
            14.,
            c.caution,
        ));
        if let Some(warning) = &receipt.warning {
            details = details.child(label(warning, 14., c.caution));
        }
    }
    details = details.child(rule()).child(
        column()
            .w_full()
            .child(row_count(
                "trash-2",
                copy(language, "Deleted for good", "Endgültig gelöscht"),
                deleted,
            ))
            .child(row_count(
                "file-text",
                copy(language, "Left in place", "Unverändert geblieben"),
                failed + not_completed,
            ))
            .child(row_count(
                "lock-keyhole",
                copy(
                    language,
                    "Protected files left out",
                    "Geschützte Dateien ausgelassen",
                ),
                protected,
            )),
    );
    ui::sweep_workspace(ring, details, exec.cleanup.offset.clone())
}

#[cfg(test)]
mod tests {
    use super::*;
    use wcleaner_core::{CandidateAssessment, CandidateDisposition};

    fn junk(path: &str) -> CleanupTarget {
        CleanupTarget::JunkFile {
            path: path.into(),
            size_bytes: 10,
            modified_unix_seconds: None,
        }
    }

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
                scan.automatic_targets.push(junk(&path));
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

    fn sample_ui(runtime: &zgx::reactive::Runtime, mask: Vec<bool>) -> CleanupUi {
        CleanupUi::new(
            runtime.signal(0),
            runtime.signal(0.),
            runtime.signal(mask),
            runtime.signal(DesktopModule::JunkFiles),
            runtime.signal(String::new()),
            true,
        )
    }

    #[test]
    fn a_file_that_could_not_be_deleted_starts_unticked_until_a_rescan() {
        let runtime = zgx::reactive::Runtime::new();
        let mask = vec![true, true, false, false, false];
        let ui = sample_ui(&runtime, mask.clone());
        let scan = scan();
        let review = Review::selected(scope(), scan.clone(), &mask).unwrap();
        let receipt = Receipt {
            outcomes: vec![Outcome::Failed, Outcome::Deleted(10)],
            ..Receipt::default()
        };
        ui.remember_stuck(&review, &receipt);
        let next = ui.initial_selection(&scan, "");
        assert!(!next[0], "the file in use is not offered again");
        assert!(next[1] && next[2], "other files are");
        ui.clear_receipt();
        assert!(!ui.initial_selection(&scan, "")[0]);
        ui.rescan();
        assert_eq!(ui.initial_selection(&scan, ""), junk_selection(&scan, ""));
    }

    #[test]
    fn approving_deletes_nothing_and_a_double_click_cannot_start_it() {
        let runtime = zgx::reactive::Runtime::new();
        let mask = vec![true, false, false, false, false];
        let ui = sample_ui(&runtime, mask.clone());
        assert!(!ui.approve(), "there is nothing to approve");
        let review = Rc::new(Review::selected(scope(), scan(), &mask).unwrap());
        ui.state.borrow_mut().review = Some(review.clone());
        let later = zgx::clock::now() + 10 * START_PAUSE;
        assert!(ui.cleared_to_start(later).is_none(), "not approved");
        assert!(ui.approve());
        assert!(!ui.approve(), "a second click is not a second consent");
        assert!(ui.state.borrow().pending.is_none());
        assert!(ui.state.borrow().receipt.is_none());
        assert!(ui.cleared_to_start(zgx::clock::now()).is_none());
        assert!(Rc::ptr_eq(&ui.cleared_to_start(later).unwrap(), &review));
    }

    #[test]
    fn going_back_or_a_new_scan_takes_approval_back() {
        let runtime = zgx::reactive::Runtime::new();
        let mask = vec![true, false, false, false, false];
        let ui = sample_ui(&runtime, mask.clone());
        let data = DesktopData {
            revision: scope().revision,
            junk_inventory: scan(),
            ..DesktopData::empty()
        };
        let later = zgx::clock::now() + 10 * START_PAUSE;
        let approve = |ui: &CleanupUi| {
            let plan = Review::selected(scope(), data.junk_inventory.clone(), &mask);
            ui.state.borrow_mut().review = plan.map(Rc::new);
            assert!(ui.approve());
            ui.invalidate(&data);
            assert!(ui.cleared_to_start(later).is_some(), "nothing changed");
        };
        approve(&ui);
        assert!(ui.close_review());
        assert!(ui.cleared_to_start(later).is_none());
        for change in 0..3 {
            approve(&ui);
            let mut fresh = data.clone();
            match change {
                0 => fresh.revision += 1,
                1 => fresh.junk_inventory = scan(),
                _ => {
                    ui.query.set("one".into());
                }
            }
            ui.invalidate(&fresh);
            assert!(!ui.is_open());
            assert!(ui.state.borrow().approved.is_none());
            ui.query.set(String::new());
        }
    }

    #[test]
    fn review_lists_every_file_at_every_window_size() {
        use zgx::widgets::Ui;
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
            data.automatic_targets.push(junk(&path));
        }
        let plan = Review::selected(scope(), scan, &[true; 199]).unwrap();
        let mut ui = Ui::new(1114., 600.);
        let offset = ui.signal(0.);
        let tree = ui.mount(review_page(&plan, false, "en", offset));
        for (w, h) in [(1114., 600.), (640., 420.), (3200., 1300.)] {
            ui.scene.borrow_mut().resize(w, h);
            for _ in 0..4 {
                ui.prepare_frame();
                ui.scene.borrow_mut().flush();
            }
            let pane = tree.find("cleanup-results").unwrap();
            let list = tree.find("cleanup-review").unwrap();
            let scene = ui.scene.borrow();
            let (pane, list) = (scene.bounds(pane), scene.bounds(list));
            assert!(pane.width >= 340. && pane.height > h * 0.4, "{pane:?}");
            assert!(list.width <= pane.width);
            assert!(list.height > 199. * 36., "every path has a line");
        }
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
        assert_eq!(one.targets(), vec![junk(r"C:\Temp\one.tmp")]);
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
    fn receipt_survives_both_stages_of_the_refresh_after_its_job() {
        let done = scope();
        let at = |revision, query: &str| Scope {
            revision,
            query: query.into(),
        };
        assert!(done.outlasts(&at(done.revision + 1, &done.query)));
        assert!(done.outlasts(&at(done.revision + 2, &done.query)));
        assert!(!done.outlasts(&at(done.revision + 3, &done.query)));
        assert!(!done.outlasts(&at(done.revision, "other")));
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
                outcomes: vec![Outcome::Deleted(42)],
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
    fn invalidated_or_replaced_reviews_cannot_approve_an_identical_plan() {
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
            outcomes: vec![Outcome::Deleted(10)],
            ..Receipt::default()
        };
        assert!(Completion::new(&review, bad, title).is_none());
        let done = Completion::new(
            &review,
            Receipt {
                outcomes: vec![Outcome::Deleted(9), Outcome::Failed],
                ..Receipt::default()
            },
            "reported partial".into(),
        )
        .unwrap();
        assert_eq!(*done.sizes, vec![10, 10, 10, 0, 0]);
        assert!(matches!(done.tiles[0], motion::ReceiptTile::Removed));
        assert!(matches!(done.tiles[1], motion::ReceiptTile::Inactive));
        assert!(matches!(done.tiles[2], motion::ReceiptTile::Unchanged));
        assert_eq!(done.totals.deleted, 1);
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
