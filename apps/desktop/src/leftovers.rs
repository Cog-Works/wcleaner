use super::{DesktopExec, scaled_font};
use std::{
    cell::RefCell,
    rc::Rc,
    sync::{
        Arc,
        atomic::{AtomicBool, Ordering},
    },
    time::{SystemTime, UNIX_EPOCH},
};
use wcleaner_core::{AccountScope, CandidateReason, InstallEntry, ScanIntensity};
use wcleaner_scanner::review::{Review, ReviewOptions, Tree};
use zgx::{
    compose::prelude::*,
    input::{InputEvent, Key},
    reactive::Signal,
};

const SUMMARY_PAGE: usize = 12;

#[derive(Clone, Copy)]
pub(super) enum Command {
    Open,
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
    summary: bool,
    summary_start: usize,
    status: String,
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
            tree: Tree::Registry,
            cursor: 0,
            summary: false,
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
        if matches!(command, Command::Open) {
            let search = query.with_untracked(|s| s.to_lowercase());
            let entry = self.data.with_untracked(|data| {
                let view_state = self.inventory_view.with_untracked(Clone::clone);
                let projection = wcleaner_core::inventory_view::project_inventory(
                    &view_state,
                    data.entries.as_slice(),
                    data.entries_metadata.as_ref(),
                    &search,
                    now(),
                );
                projection.rows.iter().find_map(|row| match row {
                    wcleaner_core::inventory_view::InventoryListRow::Entry(row) => {
                        Some(row.entry.clone())
                    }
                    wcleaner_core::inventory_view::InventoryListRow::GroupHeader { .. } => None,
                })
            });
            if let Some(entry) = entry {
                self.open_review(entry, armed);
                return true;
            }
        }
        false
    }

    fn apply_review(&self, screen: &mut Screen) {
        if self.running.with_untracked(|r| *r) || !screen.summary {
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
                self.review.offset.update(|y| *y = (*y + delta).max(0.));
                return;
            }
            Command::Summary => {
                screen.summary = !screen.summary;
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
                if let Some(sid) = wcleaner_windows::current_user_sid() {
                    let stamp = now();
                    screen.review.approve(
                        format!("review-{}-{stamp}", screen.entry.stable_id),
                        sid,
                        stamp,
                    );
                    screen.status.clear();
                    if let Some((_, approval)) = screen.review.approved(stamp) {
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
                screen.tree = match screen.tree {
                    Tree::Registry => Tree::Files,
                    Tree::Files => Tree::Registry,
                };
            }
            _ if screen.summary => return,
            Command::Previous => screen.cursor = screen.cursor.saturating_sub(1),
            Command::Next => screen.cursor = (screen.cursor + 1).min(items.len().saturating_sub(1)),
            Command::Inspect(index) if index < items.len() => screen.cursor = index,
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
        drop(state);
        self.review.redraw();
    }

    fn control(&self, label: impl Into<String>, command: Command) -> View {
        let exec = self.clone();
        let revision = self.review.revision.with_untracked(|r| *r);
        button()
            .px(8.)
            .py(5.)
            .child(text(label.into()).text_size(scaled_font(13.)))
            .on_click(move || {
                // A click queued before a rescan must never act on a different row.
                if exec.review.revision.with_untracked(|r| *r == revision) {
                    exec.dispatch(command);
                }
            })
    }

    pub(super) fn review_view(&self) -> Option<View> {
        let state = self.review.screen.borrow();
        let screen = state.as_ref()?;
        let review = &screen.review;
        let options = review.options();
        let mut page = column()
            .w_full()
            .p(16.)
            .gap(8.)
            .child(
                row()
                    .items_center()
                    .gap(16.)
                    .child(
                        text(if screen.summary {
                            "Approve leftovers"
                        } else {
                            "Review leftovers"
                        })
                        .text_size(scaled_font(22.)),
                    )
                    .child(self.control("Cancel · Esc", Command::Cancel)),
            )
            .child(line(format!(
                "{} · {} · registry {:?} · Ctrl+PgUp/PgDn to scroll",
                screen.entry.display_name, screen.entry.stable_id, screen.entry.account_scope
            )));
        if !screen.status.is_empty() {
            page = page.child(line(&screen.status));
        }
        if screen.scanning || screen.executing {
            return Some(page);
        }
        let files = review.items(Tree::Files);
        let registry = review.items(Tree::Registry);
        let selected_files = files.iter().filter(|i| i.selected()).count();
        let selected_keys = registry.iter().filter(|i| i.selected()).count();
        let bytes: u64 = files
            .iter()
            .filter(|i| i.selected())
            .map(|i| i.logical_bytes)
            .sum();
        let total: u64 = files.iter().map(|i| i.logical_bytes).sum();
        page = page.child(row().gap(6.).flex_wrap()
            .child(self.control(format!("Scope: {:?} · F4", options.scope), Command::Scope))
            .child(self.control(format!("Scan: {:?} · F6", options.intensity), Command::Intensity))
            .child(self.control(if screen.summary { "Back · F10" } else { "Review selection · F10" }, Command::Summary)))
            .child(line(format!("Selected   Registry {selected_keys}/{}   Files {selected_files}/{}   Logical size {bytes}/{total} B",
                registry.len(), files.len())))
            .child(line(format!("{} exclusions · {} scan notices",
                options.exclusions.len(), review.notices().len() + screen.notices.len())));
        if let Some((plan, _)) = review.approved(now())
            && screen.summary
        {
            page = page
                .child(line(format!(
                    "Approved {} targets. Restoring leftovers cannot undo a vendor uninstall.",
                    plan.targets.len()
                )))
                .child(self.control("Back up and remove approved items", Command::Apply));
        }
        if screen.summary {
            if selected_files + selected_keys == 0 {
                page = page.child(line("Select eligible items before approval."));
            } else {
                page = page
                    .child(line(
                        "Proposed removal after verified backup. Approval expires in 15 minutes.",
                    ))
                    .child(self.control("Approve selection · Ctrl+Enter", Command::Approve));
                let count = selected_files + selected_keys;
                if count > SUMMARY_PAGE {
                    page = page.child(
                        row()
                            .gap(8.)
                            .child(self.control("Previous · Ctrl+↑", Command::Previous))
                            .child(self.control("Next · Ctrl+↓", Command::Next))
                            .child(text(format!(
                                "{}–{} of {count}",
                                screen.summary_start + 1,
                                (screen.summary_start + SUMMARY_PAGE).min(count)
                            ))),
                    );
                }
                for item in registry
                    .iter()
                    .chain(files)
                    .filter(|i| i.selected())
                    .skip(screen.summary_start)
                    .take(SUMMARY_PAGE)
                {
                    page = page.child(line(format!(
                        "{} › {} · {}",
                        item.parent, item.name, item.context
                    )));
                }
            }
        } else {
            page = page.child(self.tree_view(screen));
        }
        if !options.exclusions.is_empty() {
            page =
                page.child(self.control("Clear exclusions and rescan", Command::ClearExclusions));
            for path in &options.exclusions {
                page = page.child(line(format!("Excluded: {path}")));
            }
        }
        for notice in review.notices().iter().chain(&screen.notices) {
            page = page.child(line(notice));
        }
        Some(
            scroll(self.review.offset.clone())
                .w_full()
                .h_full()
                .child(page),
        )
    }

    fn tree_view(&self, screen: &Screen) -> View {
        let items = screen.review.items(screen.tree);
        let mut view = column()
            .w_full()
            .gap(5.)
            .child(
                row()
                    .gap(6.)
                    .flex_wrap()
                    .child(self.control(
                        match screen.tree {
                            Tree::Registry => "Show files · F3",
                            Tree::Files => "Show registry · F3",
                        },
                        Command::Tree,
                    ))
                    .child(self.control("Select all eligible · F8", Command::SelectAll))
                    .child(self.control("Deselect all · F9", Command::Clear)),
            )
            .child(line(format!(
                "{:?} · Ctrl+↑/↓ to inspect · {} of {}",
                screen.tree,
                (screen.cursor + 1).min(items.len()),
                items.len()
            )));
        let Some(current) = items.get(screen.cursor) else {
            return view.child(line("No items in this tree."));
        };
        let start = screen.cursor / 4 * 4;
        let mut previous = None;
        for (index, item) in items.iter().enumerate().skip(start).take(4) {
            if previous != Some(&item.parent) {
                view = view.child(line(&item.parent));
                previous = Some(&item.parent);
            }
            let mark = if item.selected() {
                "[x]"
            } else if item.selectable() {
                "[ ]"
            } else {
                "—"
            };
            let focus = if index == screen.cursor { "›" } else { " " };
            view = view.child(row().pl(18.).child(self.control(
                format!("{focus} {mark} {} · {}", item.name, item.context),
                Command::Inspect(index),
            )));
        }
        let mut actions = row()
            .gap(8.)
            .flex_wrap()
            .child(self.control("Previous", Command::Previous))
            .child(self.control("Next", Command::Next));
        if current.selectable() {
            actions = actions.child(self.control(
                if current.selected() {
                    "Deselect · F7"
                } else {
                    "Select · F7"
                },
                Command::Toggle,
            ));
        }
        view.child(actions.child(self.control(
            if screen.tree == Tree::Registry {
                "Exclude key and rescan"
            } else {
                "Exclude path and rescan"
            },
            Command::Exclude,
        )))
        .child(line(format!(
            "{} › {} · {} B · {:?}",
            current.parent, current.name, current.logical_bytes, current.assessment.disposition
        )))
        .child(line(
            current
                .assessment
                .reasons
                .iter()
                .map(|reason| match reason {
                    CandidateReason::Evidence {
                        kind,
                        confidence,
                        detail,
                    } => format!("{confidence:?} confidence · {kind:?} · {detail}"),
                    CandidateReason::BelowThreshold { highest } => {
                        format!("Below scan threshold · highest confidence {highest:?}")
                    }
                    other => format!("{other:?}"),
                })
                .collect::<Vec<_>>()
                .join("  •  "),
        ))
    }
}

fn line(value: impl Into<String>) -> View {
    text(value.into())
        .text_size(scaled_font(14.))
        .text_wrap(true)
        .w_full()
}
