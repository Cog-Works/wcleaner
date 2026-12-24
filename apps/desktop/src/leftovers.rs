#[path = "precision_review.rs"]
mod precision_review;

use super::DesktopExec;
use std::{
    cell::RefCell,
    rc::Rc,
    sync::{
        Arc,
        atomic::{AtomicBool, Ordering},
    },
    time::{Duration, Instant, SystemTime, UNIX_EPOCH},
};
use wcleaner_core::{AccountScope, InstallEntry, ScanIntensity};
use wcleaner_scanner::review::{Review, ReviewOptions, Tree};
use zgx::{
    input::{InputEvent, Key},
    reactive::Signal,
};

const TREE_PAGE: usize = 8;
const SUMMARY_PAGE: usize = 12;
// Do not let a double-click on approval become a request to delete.
const APPLY_PAUSE: Duration = Duration::from_secs(1);

fn removal_ready(granted: Option<Instant>, current: Instant) -> bool {
    granted.is_some_and(|at| current.saturating_duration_since(at) >= APPLY_PAUSE)
}

#[derive(Clone, Copy, PartialEq)]
pub(super) enum Command {
    Open,
    Cancel,
    Scope,
    Intensity,
    Safe,
    Moderate,
    Advanced,
    Rescan,
    Notes,
    PageBack,
    PageForward,
    Tree,
    Previous,
    Next,
    Inspect(usize),
    Toggle,
    ToggleAt(usize),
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
    revision: Signal<u64>,
    offset: Signal<f32>,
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
    expanded: Option<usize>,
    focus: Option<Command>,
    notes_start: Option<usize>,
    approved_at: Option<Instant>,
    summary: bool,
    summary_start: usize,
    status: String,
}

impl Screen {
    fn notes_count(&self) -> usize {
        self.review.options().exclusions.len() + self.review.notices().len() + self.notices.len()
    }

    fn selection_count(&self) -> usize {
        self.review
            .items(Tree::Registry)
            .iter()
            .chain(self.review.items(Tree::Files))
            .filter(|item| item.selected())
            .count()
    }

    fn approval_expiry(&self, stamp: u64) -> Option<u64> {
        if !self.summary || self.approved_at.is_none() {
            return None;
        }
        self.review
            .approved(stamp)
            .map(|(_, approval)| approval.expires_epoch_seconds)
    }
}

impl ReviewUi {
    pub(super) fn new(revision: Signal<u64>, offset: Signal<f32>) -> Self {
        Self {
            screen: Rc::default(),
            revision,
            offset,
        }
    }

    pub(super) fn is_open(&self) -> bool {
        self.screen.borrow().is_some()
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

/// Other people's profiles and Windows' own accounts produce one line for each
/// folder. One line for each account says the same.
fn shorten(notices: Vec<String>) -> Vec<String> {
    let mut short = Vec::new();
    for notice in notices {
        let lower = notice.to_lowercase();
        let line = if lower.contains("outside local non-shared users profile roots") {
            "Windows' own service accounts were not searched.".into()
        } else if let Some(rest) = notice.get(3..)
            && lower
                .get(1..)
                .is_some_and(|text| text.starts_with(r":\users\"))
            && let Some(account) = rest.split('\\').nth(1)
            && lower.contains("(os error 5)")
        {
            format!(
                "The profile {account} was not searched. Windows doesn't let this user read it."
            )
        } else if lower.contains("(os error 2)") || lower.contains("(os error 3)") {
            // A standard folder that this account doesn't have.
            continue;
        } else {
            notice
        };
        if !short.contains(&line) {
            short.push(line);
        }
    }
    short
}

fn scan(
    entry: InstallEntry,
    options: ReviewOptions,
    first: bool,
    token: Arc<AtomicBool>,
) -> (Review, Vec<String>) {
    // The entry can be older than the uninstall that just finished.
    if let Ok(installed) = wcleaner_windows::discover_desktop_installs_with_evidence()
        && !installed
            .entries
            .iter()
            .any(|now| now.stable_id == entry.stable_id)
    {
        return scan_uninstalled(entry, options, first, installed, token);
    }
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
        present(wcleaner_windows::registry_scan_roots_for_install(&entry)),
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
    (review, shorten(notices))
}

/// A key that doesn't exist has nothing to review. It is no scan problem.
fn present(
    mut roots: Vec<wcleaner_scanner::RegistryScanRoot>,
) -> Vec<wcleaner_scanner::RegistryScanRoot> {
    roots.retain(|root| {
        wcleaner_windows::registry_key_exists(&root.view, &root.key_path) != Ok(false)
    });
    roots
}

/// The uninstaller removed the program's registration. What is left is found by
/// the program's exact name, so the first scan uses Moderate. Safe only accepts
/// the registered folder and product ID.
fn scan_uninstalled(
    entry: InstallEntry,
    mut options: ReviewOptions,
    first: bool,
    installed: wcleaner_windows::DesktopInstallDiscovery,
    token: Arc<AtomicBool>,
) -> (Review, Vec<String>) {
    if first {
        options.intensity = ScanIntensity::Moderate;
    }
    let places = wcleaner_windows::uninstalled_search_locations(&options.scope);
    let mut found = wcleaner_windows::leftovers_after_uninstall(
        &entry,
        &installed.entries,
        &places.locations,
        &wcleaner_windows::WindowsRegistryProvider,
    );
    let roots = found.roots();
    let mut notices = shorten(places.skipped);
    notices.append(&mut found.notices);
    let complete = installed.is_complete_for_current_user();
    if !complete {
        notices.push(
            "Some installed programs could not be read, so nothing can be selected. Another program could own these items."
                .into(),
        );
        notices.extend(installed.issues);
    }
    let mut review = Review::new(options);
    review.scan(
        found.files,
        present(found.registry),
        &wcleaner_windows::WindowsRegistryProvider,
        token.clone(),
    );
    review.set_uninstalled_roots(roots);
    if !complete {
        review.lock("Owner unknown · locked");
        return (review, notices);
    }
    let registry = wcleaner_windows::WindowsRegistryBackupIo::default();
    review.capture_identities(
        &wcleaner_core::install_entry_identity_hash(&entry),
        |target| {
            if token.load(Ordering::Acquire) {
                return Err("cancelled".into());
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
        if self.running.with_untracked(|running| *running) || self.review.is_open() {
            return;
        }
        armed.set(None);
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
            tree: Tree::Registry,
            cursor: 0,
            expanded: None,
            focus: None,
            notes_start: None,
            approved_at: None,
            summary: false,
            summary_start: 0,
            status: String::new(),
        });
        self.start_scan(true);
    }

    fn rescan(&self) {
        self.start_scan(false);
    }

    fn start_scan(&self, first: bool) {
        let mut state = self.review.screen.borrow_mut();
        let Some(screen) = state.as_mut() else { return };
        screen.token.store(true, Ordering::Release);
        screen.token = Arc::default();
        screen.cursor = 0;
        screen.expanded = None;
        screen.focus = None;
        screen.notes_start = None;
        screen.approved_at = None;
        screen.review.cancel();
        screen.summary = false;
        screen.notices.clear();
        screen.scanning = true;
        screen.status = "Scanning files and registry…".into();
        let options = screen.review.options().clone();
        let entry = screen.entry.clone();
        let token = screen.token.clone();
        let worker = token.clone();
        let ui = self.review.clone();
        match self.pool.spawn(move || scan(entry, options, first, worker)) {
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
                        // Open on the list that has something in it.
                        if first
                            && review.items(Tree::Registry).is_empty()
                            && !review.items(Tree::Files).is_empty()
                        {
                            screen.tree = Tree::Files;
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

    pub(super) fn review_command(
        &self,
        command: Command,
        query: &Signal<String>,
        armed: &Signal<Option<String>>,
    ) -> bool {
        if self.review.is_open() {
            self.dispatch(command);
            return true;
        }
        if matches!(command, Command::Open)
            && let Some(entry) = super::programs::current_detail(self, query)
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
        screen.approved_at = None;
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
                screen.summary = false;
                screen.status = message;
                drop(state);
                exec.review.redraw();
            }
        });
    }

    fn dispatch(&self, command: Command) {
        let mut state = self.review.screen.borrow_mut();
        let Some(screen) = state.as_mut() else { return };
        if screen.executing {
            if matches!(command, Command::Cancel) {
                screen.token.store(true, Ordering::Release);
                screen.status = "Stopping after the current item…".into();
                drop(state);
                self.review.revision.update(|r| *r += 1);
            }
            return;
        }
        if matches!(command, Command::Cancel) {
            if screen.summary {
                // Backing out always requires another explicit approval, even
                // if no checkbox changes before the next confirmation.
                screen.approved_at = None;
                screen.summary = false;
                screen.focus = Some(Command::Summary);
                screen.status.clear();
            } else if screen.notes_start.take().is_some() {
                screen.focus = Some(Command::Notes);
            } else if let Some(index) = screen.expanded.take() {
                screen.focus = Some(Command::Inspect(index));
            } else {
                drop(state);
                self.review.close();
                self.status.set("Leftover review closed.".into());
                self.review.redraw();
                return;
            }
            drop(state);
            self.review.redraw();
            return;
        }
        if screen.scanning {
            return;
        }
        if let Command::Scroll(delta) = command {
            self.review.offset.update(|y| *y = (*y + delta).max(0.));
            return;
        }
        screen.focus = Some(command);
        if let Some(start) = screen.notes_start {
            match command {
                Command::Notes => screen.notes_start = None,
                Command::Previous => screen.notes_start = Some(start.saturating_sub(SUMMARY_PAGE)),
                Command::Next if start + SUMMARY_PAGE < screen.notes_count() => {
                    screen.notes_start = Some(start + SUMMARY_PAGE);
                }
                Command::ClearExclusions if !screen.review.options().exclusions.is_empty() => {
                    let mut options = screen.review.options().clone();
                    options.exclusions.clear();
                    screen.review.reset(options);
                    drop(state);
                    self.rescan();
                    return;
                }
                _ => return,
            }
        } else if screen.summary {
            match command {
                Command::Summary => {
                    screen.summary = false;
                    screen.approved_at = None;
                    screen.status.clear();
                }
                Command::Previous => {
                    screen.summary_start = screen.summary_start.saturating_sub(SUMMARY_PAGE);
                }
                Command::Next if screen.summary_start + SUMMARY_PAGE < screen.selection_count() => {
                    screen.summary_start += SUMMARY_PAGE;
                }
                Command::Approve => self.approve_review(screen),
                Command::Apply => self.apply_review(screen),
                _ => return,
            }
        } else {
            let items = screen.review.items(screen.tree);
            match command {
                Command::Scope
                | Command::Intensity
                | Command::Safe
                | Command::Moderate
                | Command::Advanced
                | Command::Exclude
                | Command::Rescan => {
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
                        Command::Safe => options.intensity = ScanIntensity::Safe,
                        Command::Moderate => options.intensity = ScanIntensity::Moderate,
                        Command::Advanced => options.intensity = ScanIntensity::Advanced,
                        Command::Exclude => {
                            let Some(item) = screen.expanded.and_then(|index| items.get(index))
                            else {
                                return;
                            };
                            if options.exclusions.contains(&item.path) {
                                return;
                            }
                            options.exclusions.push(item.path.clone());
                        }
                        _ => {}
                    }
                    screen.review.reset(options);
                    drop(state);
                    self.rescan();
                    return;
                }
                Command::Summary if screen.selection_count() != 0 => {
                    screen.summary = true;
                    screen.approved_at = None;
                    screen.summary_start = 0;
                    screen.expanded = None;
                    screen.focus = None;
                }
                Command::Notes if screen.notes_count() != 0 => screen.notes_start = Some(0),
                Command::Tree => {
                    screen.cursor = 0;
                    screen.expanded = None;
                    screen.tree = match screen.tree {
                        Tree::Registry => Tree::Files,
                        Tree::Files => Tree::Registry,
                    };
                }
                Command::PageBack | Command::PageForward => {
                    let start = screen.cursor / TREE_PAGE * TREE_PAGE;
                    screen.cursor = if command == Command::PageBack {
                        start.saturating_sub(TREE_PAGE)
                    } else if start + TREE_PAGE < items.len() {
                        start + TREE_PAGE
                    } else {
                        return;
                    };
                    screen.expanded = None;
                    screen.focus = Some(Command::Inspect(screen.cursor));
                }
                Command::Previous | Command::Next if !items.is_empty() => {
                    screen.cursor = if command == Command::Previous {
                        screen.cursor.saturating_sub(1)
                    } else {
                        (screen.cursor + 1).min(items.len() - 1)
                    };
                    screen.expanded = Some(screen.cursor);
                    screen.focus = Some(Command::Inspect(screen.cursor));
                }
                Command::Inspect(index) if index < items.len() => {
                    screen.cursor = index;
                    screen.expanded = (screen.expanded != Some(index)).then_some(index);
                }
                Command::Toggle | Command::ToggleAt(_) => {
                    let index = if let Command::ToggleAt(index) = command {
                        index
                    } else {
                        screen.cursor
                    };
                    let Some(item) = items.get(index).filter(|item| item.selectable()) else {
                        return;
                    };
                    screen.cursor = index;
                    screen.focus = Some(Command::ToggleAt(index));
                    if screen.expanded != Some(index) {
                        screen.expanded = None;
                    }
                    screen
                        .review
                        .select(screen.tree, Some(index), !item.selected());
                }
                Command::SelectAll | Command::Clear => {
                    // Both lists: the counter and the summary show the total.
                    for tree in [Tree::Registry, Tree::Files] {
                        screen
                            .review
                            .select(tree, None, command == Command::SelectAll);
                    }
                }
                _ => return,
            }
        }
        drop(state);
        self.review.redraw();
    }

    fn approve_review(&self, screen: &mut Screen) {
        let stamp = now();
        if self.running.with_untracked(|r| *r)
            || screen.approval_expiry(stamp).is_some()
            || screen.selection_count() == 0
        {
            return;
        }
        screen.approved_at = None;
        let Some(sid) = wcleaner_windows::current_user_sid() else {
            screen.status = "Approval unavailable: user SID missing".into();
            return;
        };
        screen.review.approve(
            format!("review-{}-{stamp}", screen.entry.stable_id),
            sid,
            stamp,
        );
        let Some((_, approval)) = screen.review.approved(stamp) else {
            screen.status = "Could not approve this selection. Review the items again.".into();
            return;
        };
        let expires = approval.expires_epoch_seconds;
        let approved_at = Instant::now();
        screen.approved_at = Some(approved_at);
        screen.focus = None;
        screen.status.clear();
        let token = screen.token.clone();
        let ui = self.review.clone();
        self.tasks.spawn(async move {
            // Only the button's arming and expiry require a modal redraw. The
            // per-second clock is bound to its text node, not this focus scope.
            for pause in [
                APPLY_PAUSE,
                Duration::from_secs(expires.saturating_sub(stamp)).saturating_sub(APPLY_PAUSE),
            ] {
                zgx::timer::sleep(pause).await;
                let current = ui.screen.borrow().as_ref().is_some_and(|s| {
                    Arc::ptr_eq(&token, &s.token) && s.approved_at == Some(approved_at)
                });
                if !current || token.load(Ordering::Acquire) {
                    break;
                }
                ui.revision.update(|n| *n += 1);
            }
        });
    }
}
