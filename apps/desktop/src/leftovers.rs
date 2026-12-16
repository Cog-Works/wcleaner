use super::{DesktopExec, programs::format_size, scaled_font, workbench::Ink};
use std::{
    cell::RefCell,
    rc::Rc,
    sync::{
        Arc,
        atomic::{AtomicBool, Ordering},
    },
    time::{Duration, Instant, SystemTime, UNIX_EPOCH},
};
use wcleaner_core::resources::{tr, trf};
use wcleaner_core::{AccountScope, CandidateReason, InstallEntry, ScanIntensity};
use wcleaner_scanner::review::{Review, ReviewOptions, Tree};
use zgx::{
    compose::prelude::*,
    input::{InputEvent, Key},
    reactive::Signal,
};

const SUMMARY_PAGE: usize = 12;
// A second click in a physical double-click must not hit a newly rendered
// removal button. This UI delay supplements (never replaces) plan validation.
const APPLY_PAUSE: Duration = Duration::from_millis(800);

fn removal_ready(approved_at: Option<Instant>, current: Instant) -> bool {
    approved_at.is_some_and(|stamp| current.saturating_duration_since(stamp) >= APPLY_PAUSE)
}

#[derive(Clone, Copy)]
pub(super) enum Command {
    Open,
    Rescan,
    ToggleAt(usize),
    Cancel,
    Scope,
    Intensity,
    Tree,
    Previous,
    Next,
    Inspect(usize),
    Toggle,
    SelectAll,
    Clear,
    Exclude,
    ClearExclusions,
    Summary,
    Approve,
    Apply,
    Scroll(f32),
}

pub(super) fn shortcut(event: &InputEvent) -> Option<Command> {
    use Command::*;
    let InputEvent::KeyDown {
        key,
        modifiers,
        repeat,
    } = event
    else {
        return None;
    };
    if modifiers.shift || modifiers.meta || modifiers.alt {
        return None;
    }
    let command = match (modifiers.control, key) {
        (false, Key::Function(2)) => Open,
        (false, Key::Function(3)) => Tree,
        (false, Key::Function(4)) => Scope,
        (false, Key::Function(6)) => Intensity,
        (false, Key::Function(7)) => Toggle,
        (false, Key::Function(8)) => SelectAll,
        (false, Key::Function(9)) => Clear,
        (false, Key::Function(10)) => Summary,
        (false, Key::Escape) => Cancel,
        (true, Key::ArrowUp) => Previous,
        (true, Key::ArrowDown) => Next,
        (true, Key::PageUp) => Scroll(-200.),
        (true, Key::PageDown) => Scroll(200.),
        (true, Key::Enter) => Approve,
        _ => return None,
    };
    (!repeat || matches!(command, Previous | Next | Scroll(_))).then_some(command)
}

#[derive(Clone)]
pub(super) struct ReviewUi {
    screen: Rc<RefCell<Option<Screen>>>,
    pub(super) revision: Signal<u64>,
    offset: Signal<f32>,
    summary_offset: Signal<f32>,
}

struct Screen {
    entry: InstallEntry,
    review: Review,
    token: Arc<AtomicBool>,
    scanning: bool,
    executing: bool,
    notices: Vec<String>,
    tree: Tree,
    cursor: usize,
    summary: bool,
    approved_at: Option<Instant>,
    revealed: bool,
    scan_complete: bool,
    summary_start: usize,
    status: String,
}

impl ReviewUi {
    pub(super) fn new(
        revision: Signal<u64>,
        offset: Signal<f32>,
        summary_offset: Signal<f32>,
    ) -> Self {
        Self {
            screen: Rc::default(),
            revision,
            offset,
            summary_offset,
        }
    }

    pub(super) fn is_open(&self) -> bool {
        self.screen.borrow().is_some()
    }

    pub(super) fn leave_for_inventory(&self) -> bool {
        if self
            .screen
            .borrow()
            .as_ref()
            .is_some_and(|screen| screen.summary || screen.executing)
        {
            return false;
        }
        if self.is_open() {
            self.close();
            self.redraw();
        }
        true
    }

    pub(super) fn close(&self) {
        if let Some(mut screen) = self.screen.borrow_mut().take() {
            screen.token.store(true, Ordering::Release);
            screen.review.cancel();
        }
    }

    fn redraw(&self) {
        self.offset.set(0.);
        self.revision.update(|n| *n += 1);
    }
}

fn scan(
    entry: InstallEntry,
    options: ReviewOptions,
    token: Arc<AtomicBool>,
) -> (Review, Vec<String>) {
    let (locations, mut notices) = if options.scope == AccountScope::AllUsers {
        let report = wcleaner_windows::all_user_profile_search_locations();
        (report.locations, report.skipped)
    } else if options.scope == AccountScope::Machine {
        (vec![], vec![])
    } else {
        (wcleaner_windows::default_profile_search_locations(), vec![])
    };
    let roots = wcleaner_windows::file_scan_roots_for_install_in_locations(&entry, &locations);
    notices.extend(roots.skipped_locations);
    let mut review = Review::new(options);
    review.scan(
        roots.roots,
        wcleaner_windows::registry_scan_roots_for_install(&entry),
        &wcleaner_windows::WindowsRegistryProvider,
        token.clone(),
    );
    let registry = wcleaner_windows::WindowsRegistryBackupIo::default();
    review.capture_identities(
        &wcleaner_core::install_entry_identity_hash(&entry),
        |target| {
            if token.load(Ordering::Acquire) {
                return Err("cancelled".into());
            }
            if matches!(target, wcleaner_core::CleanupTarget::File { .. })
                && entry.account_scope != wcleaner_core::AccountScope::Machine
            {
                return Err("File removal requires machine registration".into());
            }
            wcleaner_backup::reviewed::preview(target, &registry)
        },
    );
    (review, notices)
}

fn now() -> u64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .unwrap_or_default()
        .as_secs()
}

impl DesktopExec {
    pub(super) fn open_review(&self, entry: InstallEntry, armed: &Signal<Option<String>>) {
        armed.set(None);
        self.review.close();
        let scope = entry.account_scope.clone();
        *self.review.screen.borrow_mut() = Some(Screen {
            entry,
            review: Review::new(ReviewOptions {
                scope,
                intensity: ScanIntensity::Safe,
                exclusions: vec![],
            }),
            token: Arc::default(),
            scanning: false,
            executing: false,
            notices: vec![],
            tree: Tree::Files,
            cursor: 0,
            summary: false,
            approved_at: None,
            revealed: false,
            scan_complete: false,
            summary_start: 0,
            status: String::new(),
        });
        self.rescan();
    }

    fn rescan(&self) {
        let mut state = self.review.screen.borrow_mut();
        let Some(screen) = state.as_mut() else { return };
        screen.token.store(true, Ordering::Release);
        screen.token = Arc::default();
        screen.cursor = 0;
        screen.summary = false;
        screen.notices.clear();
        screen.scanning = true;
        screen.scan_complete = false;
        screen.approved_at = None;
        screen.review.cancel();
        screen.status = "Scanning files and registry…".into();
        let options = screen.review.options().clone();
        let entry = screen.entry.clone();
        let token = screen.token.clone();
        let worker = token.clone();
        let ui = self.review.clone();
        match self.pool.spawn(move || scan(entry, options, worker)) {
            Ok(job) => self.tasks.spawn(async move {
                let result = job.await;
                let mut state = ui.screen.borrow_mut();
                let Some(screen) = state.as_mut() else { return };
                if !Arc::ptr_eq(&token, &screen.token) || token.load(Ordering::Acquire) {
                    return;
                }
                screen.scanning = false;
                match result {
                    Ok((review, notices)) => {
                        screen.scan_complete = true;
                        screen.revealed = true;
                        if review.items(screen.tree).is_empty() {
                            let other = other_tree(screen.tree);
                            if !review.items(other).is_empty() {
                                screen.tree = other;
                            }
                        }
                        screen.review = review;
                        screen.notices = notices;
                        screen.status.clear();
                    }
                    Err(error) => screen.status = format!("Scan failed: {error}"),
                }
                drop(state);
                ui.redraw();
            }),
            Err(error) => {
                screen.scanning = false;
                screen.status = format!("Cannot queue scan: {error}");
            }
        }
        drop(state);
        self.review.redraw();
    }

    pub(super) fn review_command(&self, command: Command, armed: &Signal<Option<String>>) -> bool {
        if self.review.is_open() {
            self.dispatch(command);
            return true;
        }
        if matches!(command, Command::Open)
            && let Some(entry) = self.current_program()
        {
            self.open_review(entry, armed);
            return true;
        }
        false
    }

    fn apply_review(&self, screen: &mut Screen) {
        if self.running.with_untracked(|r| *r)
            || !screen.summary
            || !removal_ready(screen.approved_at, Instant::now())
        {
            return;
        }
        let Some((plan, approval)) = screen.review.approved(now()) else {
            screen.status = "Review and approve the selection again.".into();
            return;
        };
        let plan = plan.clone();
        let approval = approval.clone();
        let total = plan.targets.len();
        let token = screen.token.clone();
        let cancel = token.clone();
        let progress = Arc::new(std::sync::atomic::AtomicUsize::new(0));
        let worker_progress = progress.clone();
        let job = self.pool.spawn(move || -> Result<String, String> {
            let mut store = wcleaner_storage::Store::open(super::desktop_history_database())
                .map_err(|e| e.to_string())?;
            let mut executor =
                wcleaner_engine::ElevatedItemExecutor::connect(&plan, &approval, now())?;
            let report = executor.run_reviewed_cleanup(
                &mut store,
                false,
                || cancel.load(Ordering::Acquire),
                |n| worker_progress.store(n, Ordering::Release),
            )?;
            let state = if report.cancelled {
                "Cancelled"
            } else if report.pending_restart {
                "Locked item. Restart and review with recover plan before recover resume --approve"
            } else if report.failed_items > 0 {
                "Stopped after failure. See operation history"
            } else {
                "Finished"
            };
            Ok(format!(
                "{state} · {} removed · {} skipped · {}",
                report.completed_items, report.skipped_items, report.operation_id
            ))
        });
        let job = match job {
            Ok(job) => job,
            Err(e) => {
                screen.status = format!("Cleanup unavailable: {e}");
                return;
            }
        };
        screen.executing = true;
        screen.status = "Waiting for the elevated worker…".into();
        self.running.set(true);
        *self.cancel_state.borrow_mut() = Some(token.clone());
        let ui = self.review.clone();
        let active = token.clone();
        self.tasks.spawn(async move {
            loop {
                zgx::timer::sleep(std::time::Duration::from_millis(250)).await;
                let mut state = ui.screen.borrow_mut();
                let Some(screen) = state.as_mut() else { break };
                if !screen.executing
                    || !Arc::ptr_eq(&active, &screen.token)
                    || active.load(Ordering::Acquire)
                {
                    break;
                }
                let n = progress.load(Ordering::Acquire);
                if n > 0 {
                    screen.status = format!("Verifying and cleaning item {n} of {total}…");
                    drop(state);
                    ui.revision.update(|r| *r += 1);
                }
            }
        });
        let exec = self.clone();
        self.tasks.spawn(async move {
            let message = match job.await {
                Ok(Ok(message)) => message,
                Ok(Err(e)) => format!("Cleanup stopped: {e}"),
                Err(e) => format!("Cleanup interrupted: {e}"),
            };
            if exec
                .cancel_state
                .borrow()
                .as_ref()
                .is_some_and(|t| Arc::ptr_eq(t, &token))
            {
                exec.cancel_state.borrow_mut().take();
                exec.running.set(false);
                exec.status.set(message.clone());
            }
            let mut state = exec.review.screen.borrow_mut();
            if let Some(screen) = state.as_mut().filter(|s| Arc::ptr_eq(&s.token, &token)) {
                screen.review.cancel();
                screen.executing = false;
                screen.scan_complete = false;
                screen.approved_at = None;
                screen.summary = false;
                screen.status = message;
                drop(state);
                exec.review.redraw();
            }
        });
    }

    fn dispatch(&self, command: Command) {
        if let Some(screen) = self
            .review
            .screen
            .borrow_mut()
            .as_mut()
            .filter(|s| s.executing)
        {
            if matches!(command, Command::Cancel) {
                screen.token.store(true, Ordering::Release);
                screen.status = "Stopping after the current item…".into();
                self.review.revision.update(|r| *r += 1);
            }
            return;
        }
        // Closing the confirmation must return to Evidence, not discard its
        // selection. A previously granted review cannot be reused on reopen.
        if self
            .review
            .screen
            .borrow()
            .as_ref()
            .is_some_and(|s| s.summary)
        {
            match command {
                Command::Cancel | Command::Summary => {
                    if let Some(screen) = self.review.screen.borrow_mut().as_mut() {
                        screen.summary = false;
                        screen.approved_at = None;
                        screen.revealed = false;
                        screen.status.clear();
                    }
                    self.review.revision.update(|n| *n += 1);
                    return;
                }
                Command::Previous
                | Command::Next
                | Command::Scroll(_)
                | Command::Approve
                | Command::Apply => {}
                _ => return,
            }
        }
        if matches!(command, Command::Cancel) {
            self.review.close();
            self.status.set("Leftover review closed.".into());
            self.review.redraw();
            return;
        }
        let mut state = self.review.screen.borrow_mut();
        let Some(screen) = state.as_mut() else { return };
        if screen.scanning {
            return;
        }
        if matches!(command, Command::Rescan) {
            drop(state);
            self.rescan();
            return;
        }
        screen.revealed = matches!(
            command,
            Command::Previous | Command::Next | Command::Tree | Command::Inspect(_)
        ) && !screen.summary;
        let items = screen.review.items(screen.tree);
        let current = items.get(screen.cursor);
        match command {
            Command::Scope | Command::Intensity | Command::Exclude | Command::ClearExclusions => {
                let mut options = screen.review.options().clone();
                match command {
                    Command::Scope => {
                        options.scope = if options.scope == AccountScope::AllUsers {
                            if screen.entry.account_scope == AccountScope::Machine {
                                AccountScope::Machine
                            } else {
                                AccountScope::CurrentUser
                            }
                        } else {
                            AccountScope::AllUsers
                        }
                    }
                    Command::Intensity => {
                        options.intensity = match options.intensity {
                            ScanIntensity::Safe => ScanIntensity::Moderate,
                            ScanIntensity::Moderate => ScanIntensity::Advanced,
                            ScanIntensity::Advanced => ScanIntensity::Safe,
                        }
                    }
                    Command::Exclude => {
                        let Some(item) = current else { return };
                        if options.exclusions.contains(&item.path) {
                            return;
                        }
                        options.exclusions.push(item.path.clone());
                    }
                    _ => options.exclusions.clear(),
                }
                screen.review.reset(options);
                drop(state);
                self.rescan();
                return;
            }
            Command::Scroll(delta) => {
                let scroll = if screen.summary {
                    &self.review.summary_offset
                } else {
                    &self.review.offset
                };
                scroll.update(|y| *y = (*y + delta).max(0.));
                return;
            }
            Command::Summary => {
                if Selection::from_review(&screen.review).selected() == 0 {
                    return;
                }
                screen.summary = true;
                screen.approved_at = None;
                screen.summary_start = 0;
            }
            Command::Previous if screen.summary => {
                screen.summary_start = screen.summary_start.saturating_sub(SUMMARY_PAGE);
            }
            Command::Next if screen.summary => {
                let count = screen
                    .review
                    .items(Tree::Registry)
                    .iter()
                    .chain(screen.review.items(Tree::Files))
                    .filter(|item| item.selected())
                    .count();
                if screen.summary_start + SUMMARY_PAGE < count {
                    screen.summary_start += SUMMARY_PAGE;
                }
            }
            Command::Apply => self.apply_review(screen),
            Command::Approve if screen.summary => {
                if screen.approved_at.is_some() && screen.review.approved(now()).is_some() {
                    return;
                }
                screen.approved_at = None;
                if let Some(sid) = wcleaner_windows::current_user_sid() {
                    let stamp = now();
                    screen.review.approve(
                        format!("review-{}-{stamp}", screen.entry.stable_id),
                        sid,
                        stamp,
                    );
                    screen.status.clear();
                    if let Some((_, approval)) = screen.review.approved(stamp) {
                        let granted = Instant::now();
                        screen.approved_at = Some(granted);
                        let ui = self.review.clone();
                        self.tasks.spawn(async move {
                            zgx::timer::sleep(APPLY_PAUSE).await;
                            if ui.screen.borrow().as_ref().is_some_and(|s| {
                                s.approved_at == Some(granted) && s.summary && !s.executing
                            }) {
                                ui.revision.update(|n| *n += 1);
                            }
                        });
                        let delay = approval.expires_epoch_seconds.saturating_sub(stamp);
                        let revision = self.review.revision.clone();
                        let token = screen.token.clone();
                        self.tasks.spawn(async move {
                            zgx::timer::sleep(std::time::Duration::from_secs(delay)).await;
                            if !token.load(Ordering::Acquire) {
                                revision.update(|n| *n += 1);
                            }
                        });
                    }
                } else {
                    screen.status = "Approval unavailable: user SID missing".into();
                }
            }
            Command::Tree => {
                screen.summary = false;
                screen.cursor = 0;
                screen.tree = other_tree(screen.tree);
            }
            _ if screen.summary => return,
            Command::Previous => screen.cursor = screen.cursor.saturating_sub(1),
            Command::Next => screen.cursor = (screen.cursor + 1).min(items.len().saturating_sub(1)),
            Command::Inspect(index) if index < items.len() => screen.cursor = index,
            Command::ToggleAt(index) => {
                if let Some(item) = items.get(index).filter(|item| item.selectable()) {
                    screen.revealed = screen.cursor != index;
                    screen.cursor = index;
                    screen
                        .review
                        .select(screen.tree, Some(index), !item.selected());
                }
            }
            Command::Toggle => {
                if let Some(item) = current {
                    screen
                        .review
                        .select(screen.tree, Some(screen.cursor), !item.selected());
                }
            }
            Command::SelectAll | Command::Clear => {
                screen
                    .review
                    .select(screen.tree, None, matches!(command, Command::SelectAll))
            }
            _ => return,
        }
        // Selecting, inspecting and opening/closing confirmation must not
        // jump back to the top of the evidence surface.
        if screen.summary
            && matches!(
                command,
                Command::Summary | Command::Previous | Command::Next
            )
        {
            self.review.summary_offset.set(0.);
        } else if matches!(command, Command::Tree) {
            self.review.offset.set(0.);
        }
        drop(state);
        self.review.revision.update(|n| *n += 1);
    }

    fn bind_review(&self, view: View, command: Command) -> View {
        let exec = self.clone();
        let revision = self.review.revision.with_untracked(|r| *r);
        view.on_click(move || {
            // Never dispatch a stale click into the results of a later scan.
            if exec.review.revision.with_untracked(|r| *r == revision) {
                exec.dispatch(command);
            }
        })
    }

    fn action(&self, ink: Ink, label: impl Into<String>, command: Command) -> View {
        self.bind_review(ink.action(label), command)
    }

    pub(super) fn review_view(&self, ink: Ink, l: &str, cx: &Context) -> Option<View> {
        let state = self.review.screen.borrow();
        let screen = state.as_ref()?;
        let options = screen.review.options();
        let scan_label = format!("{:?}", options.intensity);
        let status = if screen.scan_complete && screen.status.is_empty() {
            let result = if screen.notices.is_empty() && screen.review.notices().is_empty() {
                "workbench.complete"
            } else {
                "workbench.notices"
            };
            format!("{scan_label}   ·   {}", tr(l, result))
        } else {
            screen.status.clone()
        };
        let close = self.action(
            ink,
            tr(
                l,
                if screen.scanning || screen.executing {
                    "workbench.cancel"
                } else {
                    "workbench.close"
                },
            ),
            Command::Cancel,
        );
        let mut shell = column()
            .h_full()
            .w_full()
            .bg(rgb(ink.paper))
            .text_color(rgb(ink.fg))
            .child(ink.header(&screen.entry, l, status, close, screen.scanning));
        let mut content = column().w_full().px(20.).py(14.).gap(12.);
        if screen.scanning || screen.executing || !screen.scan_complete {
            let title = if screen.scanning {
                "workbench.scanning"
            } else {
                "workbench.evidence"
            };
            content = content
                .child(ink.title(tr(l, title)))
                .child(ink.line())
                .child(ink.hint(&screen.status));
            if screen.scanning {
                content = content.child(ink.hint(tr(l, "workbench.read-only")));
            }
            if !screen.scanning && !screen.executing {
                content =
                    content.child(self.action(ink, tr(l, "workbench.rescan"), Command::Rescan));
            }
            return Some(
                shell.child(
                    scroll(self.review.offset.clone())
                        .w_full()
                        .grow()
                        .flex_basis(0.)
                        .child(content),
                ),
            );
        }
        let selection = Selection::from_review(&screen.review);
        let scope = format!("{}: {:?} · F4", tr(l, "column.scope"), options.scope);
        let intensity = format!("{}: {scan_label} · F6", tr(l, "workbench.mode"));
        let mut tabs = row().w_full().gap(8.).items_center().flex_wrap();
        for tree in [Tree::Files, Tree::Registry] {
            let label = format!(
                "{}  {}",
                tree_label(l, tree),
                screen.review.items(tree).len()
            );
            tabs = tabs.child(if tree == screen.tree {
                column()
                    .gap(6.)
                    .child(
                        text(label)
                            .font_weight(600)
                            .text_size(scaled_font(13.))
                            .text_color(rgb(ink.accent)),
                    )
                    .child(div().h(2.).bg(rgb(ink.accent)))
            } else {
                self.action(ink, label, Command::Tree)
                    .bg(rgb(ink.paper))
                    .border(0.)
            });
        }
        content = content
            .child(
                row()
                    .items_center()
                    .flex_wrap()
                    .gap(8.)
                    .child(ink.title(tr(l, "workbench.evidence")).grow())
                    .child(self.action(ink, scope, Command::Scope))
                    .child(self.action(ink, intensity, Command::Intensity))
                    .child(self.action(ink, tr(l, "workbench.rescan"), Command::Rescan)),
            )
            .child(tabs)
            .child(ink.line())
            .child(self.tree_view(screen, ink, l, &selection));
        if !options.exclusions.is_empty() {
            content = content.child(self.action(
                ink,
                tr(l, "workbench.clear-exclusions"),
                Command::ClearExclusions,
            ));
            for path in &options.exclusions {
                content =
                    content.child(ink.hint(format!("{}: {path}", tr(l, "workbench.excluded"))));
            }
        }
        for notice in screen.review.notices().iter().chain(&screen.notices) {
            content = content.child(ink.hint(notice).text_color(rgb(ink.caution)));
        }
        let selected = selection.selected();
        let review = self.bind_review(
            ink.primary(tr(l, "workbench.review"))
                .disabled(selected == 0),
            Command::Summary,
        );
        let detail = column()
            .gap(6.)
            .child(
                text(format!(
                    "{}   ·   {}",
                    tr(l, "workbench.selected"),
                    selection.counts(l)
                ))
                .font_weight(600)
                .text_size(scaled_font(14.))
                .text_wrap(true),
            )
            .child(ink.hint(format!(
                "{}   ·   {}",
                selection.logical_size(l),
                tr(l, "workbench.not-removed")
            )));
        shell = shell
            .child(
                scroll(self.review.offset.clone())
                    .w_full()
                    .grow()
                    .flex_basis(0.)
                    .child(content),
            )
            .child(ink.tray(detail, review));
        if screen.summary {
            shell = shell.child(self.approval_dialog(screen, ink, l, cx, &selection));
        }
        Some(shell)
    }

    fn tree_view(&self, screen: &Screen, ink: Ink, l: &str, selection: &Selection) -> View {
        let items = screen.review.items(screen.tree);
        let mut list = column().gap(6.).grow().flex_basis(0.).min_w(0.);
        let Some(current) = items.get(screen.cursor) else {
            return list.child(ink.hint(tr(l, "workbench.empty-tree")));
        };
        let start = screen.cursor / 4 * 4;
        list = list.child(
            row()
                .w_full()
                .items_center()
                .justify_between()
                .child(ink.hint(format!(
                    "{}   ·   {} / {}",
                    tree_label(l, screen.tree),
                    screen.cursor + 1,
                    items.len()
                )))
                .child(ink.hint(tr(l, "workbench.inspect"))),
        );
        for (index, item) in items.iter().enumerate().skip(start).take(4) {
            let highlighted = index == screen.cursor;
            let bg = if highlighted { ink.selected } else { ink.paper };
            let border = if highlighted { ink.accent } else { ink.edge };
            let mark = if item.selected() { "✓" } else { "" };
            let check = if !item.selectable() {
                text("—")
                    .w(22.)
                    .text_color(rgb(ink.caution))
                    .accessible_label(tr(l, "workbench.blocked"))
            } else {
                let label = tr(
                    l,
                    if item.selected() {
                        "workbench.deselect"
                    } else {
                        "workbench.select"
                    },
                );
                self.bind_review(
                    button()
                        .size(21., 21.)
                        .p(0.)
                        .rounded(4.)
                        .border(1.)
                        .border_color(rgb(ink.accent))
                        .bg(rgb(if item.selected() { ink.accent } else { bg }))
                        .text_color(rgb(ink.on_accent))
                        .accessible_label(format!("{label}: {}", identity(item)))
                        .focus(move |s| s.border(2.).border_color(rgb(ink.fg)))
                        .child(text(mark).font_weight(700)),
                    Command::ToggleAt(index),
                )
            };
            let inspect = button()
                .grow()
                .flex_basis(0.)
                .min_w(0.)
                .p(3.)
                .bg(rgb(bg))
                .border(1.)
                .border_color(rgb(bg))
                .rounded(5.)
                .focus(move |s| s.border_color(rgb(ink.accent)))
                .hover(move |s| s.bg(rgb(ink.selected)))
                .accessible_label(identity(item))
                .child(
                    column()
                        .w_full()
                        .gap(4.)
                        .child(
                            text(item.name.clone())
                                .font_weight(600)
                                .text_size(scaled_font(13.))
                                .truncate(),
                        )
                        .child(ink.hint(&item.parent).truncate()),
                );
            let mut record = row()
                .w_full()
                .items_center()
                .gap(9.)
                .px(10.)
                .py(5.)
                .bg(rgb(bg))
                .border(1.)
                .border_color(rgb(border))
                .rounded(6.)
                .child(check)
                .child(self.bind_review(inspect, Command::Inspect(index)));
            if screen.tree == Tree::Files {
                record = record.child(ink.hint(format_size(Some(item.logical_bytes))));
            }
            list = list.child(record);
        }
        let mut actions = row()
            .gap(5.)
            .flex_wrap()
            .child(
                self.action(ink, tr(l, "workbench.previous"), Command::Previous)
                    .disabled(screen.cursor == 0),
            )
            .child(
                self.action(ink, tr(l, "workbench.next"), Command::Next)
                    .disabled(screen.cursor + 1 >= items.len()),
            );
        if current.selectable() {
            actions = actions.child(self.action(
                ink,
                format!(
                    "{} · F7",
                    tr(
                        l,
                        if current.selected() {
                            "workbench.deselect"
                        } else {
                            "workbench.select"
                        }
                    )
                ),
                Command::Toggle,
            ));
        }
        list = list.child(actions).child(
            row()
                .gap(5.)
                .flex_wrap()
                .child(self.action(ink, tr(l, "workbench.all"), Command::SelectAll))
                .child(self.action(ink, tr(l, "workbench.clear"), Command::Clear)),
        );
        if selection.blocked > 0 {
            list = list.child(
                ink.hint(trf(
                    l,
                    "workbench.kept-blocked",
                    &[&selection.blocked.to_string()],
                ))
                .text_color(rgb(ink.caution)),
            );
        }
        let mut card = column()
            .gap(10.)
            .w_full()
            .child(
                text(tr(l, "workbench.why"))
                    .font_weight(650)
                    .text_size(scaled_font(15.))
                    .text_wrap(true),
            )
            .child(
                text(current.name.clone())
                    .font_weight(600)
                    .text_size(scaled_font(13.))
                    .text_wrap(true),
            )
            .child(
                ink.hint(format!(
                    "{}   ·   {:?}",
                    current.context, current.assessment.disposition
                ))
                .text_color(rgb(if current.selectable() {
                    ink.accent
                } else {
                    ink.caution
                })),
            );
        if !current.selectable() {
            card = card.child(ink.hint(tr(l, "workbench.blocked")));
        }
        for reason in &current.assessment.reasons {
            let why = match reason {
                CandidateReason::Evidence {
                    kind,
                    confidence,
                    detail,
                } => format!("{confidence:?} · {kind:?} · {detail}"),
                CandidateReason::BelowThreshold { highest } => {
                    format!("{}: {highest:?}", tr(l, "workbench.threshold"))
                }
                other => format!("{other:?}"),
            };
            card = card.child(ink.hint(why));
        }
        card = card
            .child(ink.line())
            .child(ink.hint(tr(l, "programs.location")).font_weight(600))
            .child(ink.hint(identity(current)).text_color(rgb(ink.fg)));
        if screen.tree == Tree::Files {
            card = card.child(ink.hint(format!(
                "{}: {}",
                tr(l, "workbench.bytes"),
                format_size(Some(current.logical_bytes))
            )));
        }
        card = card.child(self.action(ink, tr(l, "workbench.exclude"), Command::Exclude));
        let panel = ink.inspector(card, screen.revealed);
        if scaled_font(12.) > 16. {
            column()
                .w_full()
                .gap(14.)
                .child(list.flex_basis(scaled_font(440.)))
                .child(panel)
        } else {
            row()
                .w_full()
                .items_start()
                .gap(16.)
                .child(list)
                .child(column().w_percent(39.).child(panel))
        }
    }

    fn approval_dialog(
        &self,
        screen: &Screen,
        ink: Ink,
        l: &str,
        cx: &Context,
        selection: &Selection,
    ) -> View {
        let approved = screen.approved_at.is_some() && screen.review.approved(now()).is_some();
        let title = trf(l, "workbench.review-title", &[&screen.entry.display_name]);
        let stamp = self.review.revision.with_untracked(|r| *r);
        let dismiss = self.clone();
        let key_exec = self.clone();
        let count = selection.selected();
        let section = |mark: &str, title: &str, body: String| {
            row()
                .gap(12.)
                .items_center()
                .w_full()
                .child(ink.tile(mark, scaled_font(32.)))
                .child(
                    column()
                        .gap(4.)
                        .grow()
                        .flex_basis(0.)
                        .child(
                            text(tr(l, title))
                                .font_weight(600)
                                .text_size(scaled_font(13.)),
                        )
                        .child(ink.hint(body)),
                )
        };
        let mut body = column()
            .w_full()
            .gap(14.)
            .child(section(
                "✓",
                "workbench.selected",
                format!(
                    "{}   /   {}",
                    selection.counts(l),
                    selection.logical_size(l)
                ),
            ))
            .child(section("–", "workbench.kept", selection.kept(l)))
            .child(section("↶", "workbench.before", tr(l, "workbench.backup")))
            .child(ink.hint(format!(
                "{}: {:?}   ·   {:?}   ·   {}",
                tr(l, "column.scope"),
                screen.review.options().scope,
                screen.review.options().intensity,
                screen.entry.stable_id
            )));
        if !screen.status.is_empty() {
            body = body.child(ink.hint(&screen.status).text_color(rgb(ink.caution)));
        }
        for item in screen
            .review
            .items(Tree::Registry)
            .iter()
            .chain(screen.review.items(Tree::Files))
            .filter(|item| item.selected())
            .skip(screen.summary_start)
            .take(SUMMARY_PAGE)
        {
            body = body.child(ink.hint(format!("{}   ·   {}", identity(item), item.context)));
        }
        let mut dialog = modal(title.clone(), cx.state(true))
            .id("review-confirmation")
            .dismiss_on_backdrop(false)
            .autofocus(true)
            .on_dismiss(move || {
                if dismiss.review.revision.with_untracked(|r| *r == stamp) {
                    dismiss.dispatch(Command::Cancel);
                }
            })
            .on_event(move |event| {
                if event.phase != zgx::input::EventPhase::Bubble
                    && let Some(
                        command @ (Command::Approve
                        | Command::Summary
                        | Command::Previous
                        | Command::Next
                        | Command::Scroll(_)),
                    ) = shortcut(&event.event)
                    && key_exec.review.revision.with_untracked(|r| *r == stamp)
                {
                    key_exec.dispatch(command);
                    event.prevent_default();
                    event.stop_propagation();
                }
            })
            .w(510.)
            .max_w_percent(94.)
            .h(scaled_font(535.))
            .max_h_percent(92.)
            .p(22.)
            .gap(12.)
            .bg(rgb(ink.card))
            .text_color(rgb(ink.fg))
            .rounded(13.)
            .border(1.)
            .border_color(rgb(ink.edge))
            .child(ink.title(title).truncate())
            .child(ink.hint(tr(
                l,
                if approved {
                    "workbench.approved"
                } else {
                    "workbench.separate"
                },
            )))
            .child(ink.line())
            .child(
                scroll(self.review.summary_offset.clone())
                    .focusable(false)
                    .w_full()
                    .grow()
                    .flex_basis(0.)
                    .child(body),
            )
            .child(ink.line());
        let cancel = self
            .action(ink, tr(l, "workbench.cancel"), Command::Cancel)
            .id("review-cancel")
            .focus(move |style| style.border_color(rgb(ink.accent)).border(2.));
        let confirm = if approved {
            self.bind_review(
                ink.primary(tr(l, "workbench.remove"))
                    .id("review-remove")
                    .disabled(!removal_ready(screen.approved_at, Instant::now())),
                Command::Apply,
            )
        } else {
            let label = trf(l, "workbench.approve", &[&count.to_string()]);
            self.bind_review(ink.primary(label).id("review-approve"), Command::Approve)
        };
        // Cancel is intentionally the first focusable control. Even after
        // approval, Enter must not be an implicit request to remove anything.
        dialog = dialog.child(
            row()
                .w_full()
                .justify_end()
                .flex_wrap()
                .gap(10.)
                .child(cancel)
                .child(confirm),
        );
        if count > SUMMARY_PAGE {
            let end = (screen.summary_start + SUMMARY_PAGE).min(count);
            dialog = dialog.child(
                row()
                    .w_full()
                    .items_center()
                    .gap(8.)
                    .child(
                        self.action(ink, tr(l, "workbench.previous"), Command::Previous)
                            .disabled(screen.summary_start == 0),
                    )
                    .child(ink.hint(format!("{}–{end} / {count}", screen.summary_start + 1)))
                    .child(
                        self.action(ink, tr(l, "workbench.next"), Command::Next)
                            .disabled(end == count),
                    ),
            );
        }
        dialog.child(ink.hint(tr(l, "workbench.esc")))
    }
}

/// A shared registry key can hold several independently selectable values.
/// The scanner's parent includes the x86/x64 view; path alone loses both.
fn identity(item: &wcleaner_scanner::review::Item) -> String {
    if item.parent.is_empty() {
        item.name.clone()
    } else {
        format!("{} › {}", item.parent, item.name)
    }
}

fn other_tree(tree: Tree) -> Tree {
    match tree {
        Tree::Registry => Tree::Files,
        Tree::Files => Tree::Registry,
    }
}

fn tree_label(l: &str, tree: Tree) -> String {
    tr(
        l,
        match tree {
            Tree::Files => "workbench.files",
            Tree::Registry => "workbench.registry",
        },
    )
}

#[derive(Debug, Default, PartialEq)]
struct Selection {
    files: usize,
    keys: usize,
    kept_files: usize,
    kept_keys: usize,
    blocked: usize,
    logical_bytes: u64,
}

impl Selection {
    fn from_review(review: &Review) -> Self {
        let mut total = Self::default();
        for tree in [Tree::Files, Tree::Registry] {
            for item in review.items(tree) {
                if item.selected() {
                    if tree == Tree::Files {
                        total.files += 1;
                        total.logical_bytes =
                            total.logical_bytes.saturating_add(item.logical_bytes);
                    } else {
                        total.keys += 1;
                    }
                } else {
                    if tree == Tree::Files {
                        total.kept_files += 1;
                    } else {
                        total.kept_keys += 1;
                    }
                    total.blocked += usize::from(!item.selectable());
                }
            }
        }
        total
    }

    fn selected(&self) -> usize {
        self.files + self.keys
    }

    fn counts(&self, l: &str) -> String {
        trf(
            l,
            "workbench.counts",
            &[&self.files.to_string(), &self.keys.to_string()],
        )
    }

    fn logical_size(&self, l: &str) -> String {
        format!(
            "{}: {}",
            tr(l, "workbench.bytes"),
            format_size(Some(self.logical_bytes))
        )
    }

    fn kept(&self, l: &str) -> String {
        let kept = trf(
            l,
            "workbench.counts",
            &[&self.kept_files.to_string(), &self.kept_keys.to_string()],
        );
        if self.blocked == 0 {
            kept
        } else {
            format!(
                "{kept}   ·   {}",
                trf(l, "workbench.kept-blocked", &[&self.blocked.to_string()])
            )
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use wcleaner_core::{Confidence, EvidenceKind, OwnershipEvidence, RegistryView};
    use wcleaner_scanner::{RegistryProvider, RegistryScanRoot};

    #[test]
    fn approving_is_never_a_double_click_shortcut_to_removal() {
        let stamp = Instant::now();
        assert!(!removal_ready(None, stamp + APPLY_PAUSE));
        assert!(!removal_ready(
            Some(stamp),
            stamp + Duration::from_millis(250)
        ));
        assert!(removal_ready(Some(stamp), stamp + APPLY_PAUSE));
        let press = |repeat| InputEvent::KeyDown {
            key: Key::Enter,
            modifiers: zgx::input::Modifiers {
                control: true,
                ..Default::default()
            },
            repeat,
        };
        assert!(matches!(shortcut(&press(false)), Some(Command::Approve)));
        assert!(shortcut(&press(true)).is_none());
    }

    struct FixtureRegistry;
    impl RegistryProvider for FixtureRegistry {
        fn subkeys(&self, _: &RegistryView, _: &str) -> Result<Vec<String>, String> {
            Ok(vec![])
        }
        fn values(&self, _: &RegistryView, _: &str) -> Result<Vec<(String, String)>, String> {
            Ok(vec![
                ("Alpha".into(), "FixtureApp".into()),
                ("Beta".into(), "FixtureApp".into()),
                ("Unrelated".into(), "Other".into()),
            ])
        }
    }

    #[test]
    fn review_counts_and_labels_keep_value_and_registry_view_identity() {
        let mut review = Review::new(ReviewOptions {
            scope: AccountScope::CurrentUser,
            intensity: ScanIntensity::Safe,
            exclusions: vec![],
        });
        let roots = [RegistryView::X64, RegistryView::X86]
            .into_iter()
            .map(|view| RegistryScanRoot {
                key_path: r"HKCU\Shared".into(),
                view,
                shared_key: true,
                match_terms: vec!["FixtureApp".into()],
                evidence: vec![OwnershipEvidence {
                    kind: EvidenceKind::ProductId,
                    detail: "fixture registration".into(),
                    confidence: Confidence::High,
                }],
            })
            .collect();
        review.scan(vec![], roots, &FixtureRegistry, Arc::default());
        let labels = review
            .items(Tree::Registry)
            .iter()
            .map(identity)
            .collect::<std::collections::BTreeSet<_>>();
        assert_eq!(labels.len(), 4);
        assert!(
            labels
                .iter()
                .all(|name| name.contains("Alpha") || name.contains("Beta"))
        );
        assert!(labels.iter().any(|name| name.starts_with("X86")));
        assert!(labels.iter().any(|name| name.starts_with("X64")));
        assert_eq!(Selection::from_review(&review).selected(), 0);
        review.select(Tree::Registry, Some(1), true);
        assert_eq!(
            Selection::from_review(&review),
            Selection {
                keys: 1,
                kept_keys: 3,
                ..Default::default()
            }
        );
        assert!(review.approved(0).is_none());
    }
}
