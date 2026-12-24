//! Uninstalling one or several programs from a reviewed list.
//!
//! Choose, review, approve, start. Approval belongs to one exact list: any
//! change to it, to the inventory, the search or the page takes it back, and
//! approving starts nothing. The whole list is one journaled operation with one
//! verified restore point. Windows runs one uninstaller at a time; one that
//! fails is reported and the next one still runs.
use super::*;
use crate::{
    DesktopModule,
    precision::{Action, bar_button},
};
use std::{
    cell::RefCell,
    sync::{
        Mutex,
        atomic::{AtomicBool, Ordering},
    },
    time::{Duration, Instant},
};
use wcleaner_core::{CleanupTarget, resources::trf};

/// A double click on Approve must not also start the uninstall.
pub(crate) const START_PAUSE: Duration = Duration::from_secs(1);
/// The review shows every program, so keep it a list a person can read.
pub(crate) const LIMIT: usize = 100;

#[derive(Clone, Debug, PartialEq)]
enum Check {
    Waiting,
    Ready {
        quiet: bool,
        /// The uninstaller has no signature. Approval covers only this file.
        unsigned: Option<String>,
    },
    /// Left out of the plan, with the reason on screen.
    Blocked(String),
}

#[derive(Clone, Debug, PartialEq)]
struct Item {
    entry: InstallEntry,
    check: Check,
}

#[derive(Clone, Debug, PartialEq)]
struct Scope {
    revision: u64,
    query: String,
}

#[derive(Clone)]
struct Review {
    /// Tells a late check apart from one for an earlier list.
    id: u64,
    scope: Scope,
    items: Vec<Item>,
    /// Make a Windows restore point before the first program.
    restore_point: bool,
    approved: Option<Instant>,
}

impl Review {
    fn checking(&self) -> bool {
        self.items.iter().any(|item| item.check == Check::Waiting)
    }

    fn ready(&self) -> impl Iterator<Item = &Item> {
        self.items
            .iter()
            .filter(|item| matches!(item.check, Check::Ready { .. }))
    }

    fn can_approve(&self) -> bool {
        self.approved.is_none() && !self.checking() && self.ready().next().is_some()
    }

    fn can_start(&self, now: Instant) -> bool {
        !self.checking()
            && self
                .approved
                .is_some_and(|at| now.saturating_duration_since(at) >= START_PAUSE)
    }

    fn remove(&mut self, stable_id: &str) {
        self.items.retain(|item| item.entry.stable_id != stable_id);
        self.approved = None;
    }

    /// The exact approved targets, in the order they are shown.
    fn job(&self) -> Vec<Target> {
        self.ready()
            .map(|item| Target {
                entry: item.entry.clone(),
                unsigned: match &item.check {
                    Check::Ready { unsigned, .. } => unsigned.clone(),
                    _ => None,
                },
            })
            .collect()
    }
}

#[derive(Clone)]
struct Target {
    entry: InstallEntry,
    unsigned: Option<String>,
}

#[derive(Clone, Debug, PartialEq)]
enum Outcome {
    Waiting,
    Running,
    Removed,
    /// Windows has to restart before the program is really gone.
    Restart,
    Failed(String),
    NotStarted,
}

impl Outcome {
    fn finished(&self) -> bool {
        !matches!(self, Self::Waiting | Self::Running)
    }
}

#[derive(Clone)]
struct Line {
    entry: InstallEntry,
    outcome: Outcome,
    /// The leftover review was opened for this program.
    reviewed: bool,
}

#[derive(Clone)]
struct Run {
    lines: Vec<Line>,
    stop: Arc<AtomicBool>,
    started: bool,
    done: bool,
    /// Why nothing ran, or why it ended early.
    note: Option<String>,
}

impl Run {
    fn count(&self, test: impl Fn(&Outcome) -> bool) -> usize {
        self.lines.iter().filter(|line| test(&line.outcome)).count()
    }

    fn update(&mut self, states: &[(String, Outcome)]) {
        for line in &mut self.lines {
            if let Some((_, outcome)) = states.iter().find(|(id, _)| *id == line.entry.stable_id) {
                line.outcome = outcome.clone();
            }
        }
    }

    fn finish(&mut self, result: Result<Finished, String>) {
        self.done = true;
        match result {
            Ok(finished) => {
                self.update(&finished.states);
                if finished.pending_restart {
                    // The engine stops at the program that asked for it. Its
                    // files go away with the restart, not before.
                    if let Some(last) = self
                        .lines
                        .iter_mut()
                        .rfind(|line| line.outcome == Outcome::Removed)
                    {
                        last.outcome = Outcome::Restart;
                    }
                }
            }
            Err(error) => self.note = Some(error),
        }
        for line in &mut self.lines {
            if !line.outcome.finished() {
                line.outcome = if line.outcome == Outcome::Running {
                    // It started and nothing says how it ended.
                    Outcome::Failed(String::new())
                } else {
                    Outcome::NotStarted
                };
            }
        }
    }

    fn next_leftovers(&self) -> Option<&InstallEntry> {
        self.lines
            .iter()
            .find(|line| line.outcome == Outcome::Removed && !line.reviewed)
            .map(|line| &line.entry)
    }

    fn unfinished(&self) -> Vec<InstallEntry> {
        self.lines
            .iter()
            .filter(|line| matches!(line.outcome, Outcome::Failed(_) | Outcome::NotStarted))
            .map(|line| line.entry.clone())
            .collect()
    }
}

struct Finished {
    states: Vec<(String, Outcome)>,
    pending_restart: bool,
}

#[derive(Clone, Default)]
enum Stage {
    #[default]
    Closed,
    Review(Review),
    Run(Run),
}

#[derive(Clone)]
pub(crate) struct BulkUi {
    pub(crate) revision: Signal<u64>,
    offset: Signal<f32>,
    stage: Rc<RefCell<Stage>>,
    next: Rc<std::cell::Cell<u64>>,
}

impl BulkUi {
    pub(crate) fn new(revision: Signal<u64>, offset: Signal<f32>) -> Self {
        Self {
            revision,
            offset,
            stage: Rc::default(),
            next: Rc::default(),
        }
    }

    fn redraw(&self) {
        self.revision.update(|n| *n = n.wrapping_add(1));
    }

    pub(crate) fn is_open(&self) -> bool {
        !matches!(*self.stage.borrow(), Stage::Closed)
    }

    fn running(&self) -> bool {
        matches!(&*self.stage.borrow(), Stage::Run(run) if !run.done)
    }

    /// Back to the list. A running uninstall can't be dismissed.
    pub(crate) fn close(&self) -> bool {
        if !self.is_open() || self.running() {
            return false;
        }
        *self.stage.borrow_mut() = Stage::Closed;
        self.redraw();
        true
    }

    /// Consent never outlives the list it was given for.
    pub(crate) fn invalidate(&self, module: &DesktopModule, query: &str, revision: u64) {
        let stale = match &*self.stage.borrow() {
            Stage::Review(review) => {
                *module != DesktopModule::Programs
                    || review.scope.query != query
                    || review.scope.revision != revision
            }
            _ => false,
        };
        if stale {
            self.close();
        }
    }

    fn checked(&self, id: u64, results: Vec<(String, Check)>) {
        if let Stage::Review(review) = &mut *self.stage.borrow_mut() {
            if review.id != id {
                return;
            }
            for item in &mut review.items {
                if let Some((_, check)) = results
                    .iter()
                    .find(|(stable_id, _)| *stable_id == item.entry.stable_id)
                {
                    item.check = check.clone();
                }
            }
        } else {
            return;
        }
        self.redraw();
    }

    fn remove(&self, stable_id: &str) {
        let empty = {
            let mut stage = self.stage.borrow_mut();
            let Stage::Review(review) = &mut *stage else {
                return;
            };
            review.remove(stable_id);
            review.items.is_empty()
        };
        if empty {
            self.close();
        } else {
            self.redraw();
        }
    }

    /// The approval covers this choice too, so a change takes it back.
    fn set_restore_point(&self, wanted: bool) -> bool {
        {
            let mut stage = self.stage.borrow_mut();
            let Stage::Review(review) = &mut *stage else {
                return false;
            };
            review.restore_point = wanted;
            review.approved = None;
        }
        self.redraw();
        true
    }

    fn approve(&self) -> bool {
        {
            let mut stage = self.stage.borrow_mut();
            let Stage::Review(review) = &mut *stage else {
                return false;
            };
            if !review.can_approve() {
                return false;
            }
            review.approved = Some(zgx::clock::now());
        }
        self.redraw();
        true
    }

    fn stop(&self) {
        if let Stage::Run(run) = &*self.stage.borrow() {
            run.stop.store(true, Ordering::Release);
        }
        self.redraw();
    }
}

/// Only what Windows will really run, resolved away from the UI thread. A
/// single program keeps its own window, as before; a list prefers quiet runs.
fn check(entry: &InstallEntry, quiet: bool) -> Check {
    let entries = std::slice::from_ref(entry);
    let resolved = if quiet {
        wcleaner_windows::resolve_vendor_uninstall_invocation_preferring_quiet(
            entries,
            &entry.stable_id,
        )
    } else {
        wcleaner_windows::resolve_vendor_uninstall_invocation(entries, &entry.stable_id)
    };
    match resolved {
        Ok(invocation) => Check::Ready {
            quiet: invocation.quiet_command,
            unsigned: invocation.unsigned_sha256().map(str::to_owned),
        },
        Err(error) => Check::Blocked(error.to_string()),
    }
}

fn item_states(items: &[wcleaner_storage::OperationItemRecord]) -> Vec<(String, Outcome)> {
    items
        .iter()
        .filter_map(|item| {
            let CleanupTarget::InstallEntry { stable_id, .. } =
                serde_json::from_str(&item.target_json).ok()?
            else {
                return None;
            };
            let outcome = match item.state.as_str() {
                "completed" => Outcome::Removed,
                "failed" => Outcome::Failed(failure(&item.payload_json)),
                "in_progress" => Outcome::Running,
                _ => Outcome::Waiting,
            };
            Some((stable_id, outcome))
        })
        .collect()
}

fn failure(payload: &str) -> String {
    let Ok(payload) = serde_json::from_str::<serde_json::Value>(payload) else {
        return String::new();
    };
    payload["error"].as_str().unwrap_or_default().to_owned()
}

fn journal(operation: &str) -> Vec<(String, Outcome)> {
    wcleaner_storage::ReadOnlyStore::open_existing(crate::desktop_history_database())
        .ok()
        .and_then(|store| store.operation_history_record(operation).ok().flatten())
        .map(|record| item_states(&record.items))
        .unwrap_or_default()
}

/// One plan, one approval, one restore point if wanted, through the same engine as the
/// command line. Blocks; never call it on the UI thread.
fn execute(
    targets: &[Target],
    restore_point: bool,
    stop: &AtomicBool,
    progress: &Mutex<Option<Vec<(String, Outcome)>>>,
) -> Result<Finished, String> {
    let first = targets.first().ok_or("nothing was selected")?;
    let user_sid = wcleaner_windows::current_user_sid()
        .ok_or_else(|| "current user SID unavailable".to_string())?;
    let now = now_epoch_seconds();
    let identity = targets
        .iter()
        .map(|target| target.entry.stable_id.as_str())
        .collect::<Vec<_>>()
        .join(";");
    let plan = wcleaner_core::OperationPlan {
        id: format!(
            "desktop-vendor-uninstall-{}",
            wcleaner_core::stable_hex_digest(format!("{identity}|{now}|{user_sid}").as_bytes())
        ),
        module: wcleaner_core::Module::DesktopUninstall,
        account_scope: first.entry.account_scope.clone(),
        scan_intensity: Some(wcleaner_core::ScanIntensity::Safe),
        targets: targets
            .iter()
            .map(|target| {
                wcleaner_core::install_entry_target_allowing_unsigned(
                    &target.entry,
                    target.unsigned.clone(),
                )
            })
            .collect(),
        requested_by_sid: user_sid.clone(),
        created_epoch_seconds: now,
    };
    let approval = wcleaner_core::Approval {
        operation_id: plan.id.clone(),
        plan_fingerprint: plan.fingerprint(),
        account_scope: plan.account_scope.clone(),
        granted_by_sid: user_sid,
        // The worker checks this again before each program. People answer the
        // questions of a vendor's window, so allow ten minutes per extra
        // program, inside the shared upper bound.
        expires_epoch_seconds: wcleaner_core::approval_expiration_epoch_seconds(
            now,
            (targets.len() - 1).saturating_mul(120),
        ),
    };
    let mut executor =
        wcleaner_engine::ElevatedItemExecutor::connect_with_error(&plan, &approval, now)
            .map_err(|error| error.to_string())?;
    let mut store = wcleaner_storage::Store::open(crate::desktop_history_database())
        .map_err(|error| error.to_string())?;
    let execution = wcleaner_engine::execute_vendor_uninstall_with_restore_preflight(
        &mut store,
        &plan,
        &approval,
        &mut executor,
        &mut || {
            // Called between programs, after the last one is in the journal.
            *progress.lock().unwrap() = Some(journal(&plan.id));
            stop.load(Ordering::Acquire)
        },
        now,
        wcleaner_engine::VendorUninstallExecutionOptions {
            mode: if targets.len() == 1 {
                wcleaner_engine::VendorUninstallMode::Interactive
            } else {
                wcleaner_engine::VendorUninstallMode::PreferQuiet
            },
            restore_point_fallback: crate::restore_point_policy(restore_point),
        },
    )
    .map_err(|error| crate::vendor_engine_error(&error))?;
    let items = store
        .all_operation_items(&plan.id)
        .map_err(|error| error.to_string())?;
    Ok(Finished {
        states: item_states(&items),
        pending_restart: execution.vendor.pending_restart,
    })
}

/// Everything ticked and visible, or the program in the side panel.
pub(crate) fn chosen(exec: &DesktopExec, query: &Signal<String>) -> Vec<InstallEntry> {
    let search = query.with_untracked(|s| s.to_lowercase());
    let selected = exec.data.with_untracked(|data| {
        let state = exec.inventory_view.with_untracked(Clone::clone);
        if state.selected_ids.is_empty() {
            return Vec::new();
        }
        let projection = project_inventory_shared(
            &state,
            &data.entries,
            &data.entries_metadata,
            &search,
            now_epoch_seconds(),
        );
        visible_rows(&projection)
            .filter(|row| row.selected)
            .map(|row| (*row.entry).clone())
            .collect::<Vec<_>>()
    });
    if selected.is_empty() {
        current_detail(exec, query).into_iter().collect()
    } else {
        selected
    }
}

/// Opens the list for review. Nothing is armed or started.
pub(crate) fn open(
    exec: &Rc<DesktopExec>,
    query: &Signal<String>,
    language: &str,
    entries: Vec<InstallEntry>,
) {
    if exec.bulk.running() || exec.review.is_open() || exec.running.with_untracked(|r| *r) {
        exec.status.set(tr(language, "status.another-op-running"));
        return;
    }
    if entries.is_empty() || entries.iter().any(|entry| !is_current(exec, entry)) {
        exec.status
            .set(tr(language, "programs.uninstall-no-target"));
        return;
    }
    if entries.len() > LIMIT {
        exec.status.set(
            phrase(
                language,
                "Choose 100 programs or fewer at a time.",
                "Wählen Sie höchstens 100 Programme auf einmal.",
            )
            .into(),
        );
        return;
    }
    let ui = exec.bulk.clone();
    let id = ui.next.get().wrapping_add(1);
    ui.next.set(id);
    *ui.stage.borrow_mut() = Stage::Review(Review {
        id,
        scope: Scope {
            revision: exec.data.with_untracked(|data| data.revision),
            query: query.with_untracked(|q| q.to_lowercase()),
        },
        items: entries
            .iter()
            .map(|entry| Item {
                entry: entry.clone(),
                check: Check::Waiting,
            })
            .collect(),
        restore_point: wcleaner_core::settings::load_settings().restore_point_before_uninstall,
        approved: None,
    });
    ui.offset.set(0.);
    ui.redraw();
    if crate::fixture::current().is_some() {
        let results = entries
            .into_iter()
            .map(|entry| (entry.stable_id, Check::Blocked("synthetic data".into())))
            .collect();
        ui.checked(id, results);
        return;
    }
    let quiet = entries.len() > 1;
    let worker = move || {
        entries
            .into_iter()
            .map(|entry| {
                let check = check(&entry, quiet);
                (entry.stable_id, check)
            })
            .collect::<Vec<_>>()
    };
    match exec.pool.spawn(worker) {
        Ok(job) => exec.tasks.spawn(async move {
            match job.await {
                Ok(results) => ui.checked(id, results),
                Err(_) => {
                    ui.close();
                }
            }
        }),
        Err(error) => {
            exec.status.set(error.to_string());
            ui.close();
        }
    }
}

fn approve(exec: &Rc<DesktopExec>) {
    if !exec.bulk.approve() {
        return;
    }
    let ui = exec.bulk.clone();
    exec.tasks.spawn(async move {
        zgx::timer::sleep(START_PAUSE).await;
        ui.redraw();
    });
}

fn start(exec: &Rc<DesktopExec>, query: &Signal<String>, language: &str) {
    if crate::fixture::current().is_some() || exec.running.with_untracked(|r| *r) {
        return;
    }
    let now = zgx::clock::now();
    let review = match &*exec.bulk.stage.borrow() {
        Stage::Review(review) if review.can_start(now) => review.clone(),
        _ => return,
    };
    let targets = review.job();
    let scope = Scope {
        revision: exec.data.with_untracked(|data| data.revision),
        query: query.with_untracked(|q| q.to_lowercase()),
    };
    if scope != review.scope || targets.iter().any(|t| !is_current(exec, &t.entry)) {
        exec.bulk.close();
        exec.status
            .set(tr(language, "programs.uninstall-no-target"));
        return;
    }
    let stop = Arc::new(AtomicBool::new(false));
    *exec.bulk.stage.borrow_mut() = Stage::Run(Run {
        lines: targets
            .iter()
            .map(|target| Line {
                entry: target.entry.clone(),
                outcome: Outcome::Waiting,
                reviewed: false,
            })
            .collect(),
        stop: stop.clone(),
        started: false,
        done: false,
        note: None,
    });
    // The title bar's Cancel only drops a scan's result. An uninstaller that
    // has started can't be taken back, so offer only "Stop after this app".
    exec.cancel_state.borrow_mut().take();
    exec.running.set(true);
    exec.status.set(String::new());
    exec.bulk.redraw();
    let progress = Arc::new(Mutex::new(None));
    let shared = progress.clone();
    let job = exec
        .pool
        .spawn(move || execute(&targets, review.restore_point, &stop, &shared));
    let ui = exec.bulk.clone();
    exec.tasks.spawn(async move {
        while ui.running() {
            zgx::timer::sleep(Duration::from_millis(200)).await;
            let Some(states) = progress.lock().unwrap().take() else {
                continue;
            };
            if let Stage::Run(run) = &mut *ui.stage.borrow_mut()
                && !run.done
            {
                run.started = true;
                run.update(&states);
                if !run.stop.load(Ordering::Acquire)
                    && !run.lines.iter().any(|l| l.outcome == Outcome::Running)
                    && let Some(line) = run
                        .lines
                        .iter_mut()
                        .find(|line| line.outcome == Outcome::Waiting)
                {
                    line.outcome = Outcome::Running;
                }
            } else {
                continue;
            }
            ui.redraw();
        }
    });
    let exec = exec.clone();
    let tasks = exec.tasks.clone();
    let language = language.to_owned();
    tasks.spawn(async move {
        let result = match job {
            Ok(job) => match job.await {
                Ok(result) => result,
                Err(error) => Err(error.to_string()),
            },
            Err(error) => Err(error.to_string()),
        };
        let summary = {
            let mut stage = exec.bulk.stage.borrow_mut();
            let Stage::Run(run) = &mut *stage else { return };
            run.finish(result);
            finished_summary(run, &language)
        };
        exec.running.set(false);
        exec.inventory_view.update(|view| {
            view.clear_selection();
        });
        exec.bulk.redraw();
        crate::start_desktop_inventory_load_with_operation_status(
            &exec.pool,
            &exec.tasks,
            exec.data.clone(),
            exec.status.clone(),
            exec.running.clone(),
            exec.inventory_view.clone(),
            exec.cancel_state.clone(),
            Some(summary),
        );
    });
}

/// Why nothing ran, in words. The engine's own message is for the log.
fn plain_note(message: &str, language: &str) -> String {
    if message.starts_with("restore point ") {
        return phrase(
            language,
            "Windows couldn't make a restore point, so nothing was uninstalled. Turn on System Protection for this drive in Windows, or uninstall without a restore point.",
            "Windows konnte keinen Wiederherstellungspunkt erstellen, daher wurde nichts deinstalliert. Aktivieren Sie in Windows den Computerschutz für dieses Laufwerk oder deinstallieren Sie ohne Wiederherstellungspunkt.",
        )
        .to_owned();
    }
    message.to_owned()
}

fn finished_summary(run: &Run, language: &str) -> String {
    let removed = run.count(|o| matches!(o, Outcome::Removed | Outcome::Restart));
    let all = run.lines.len();
    phrase(
        language,
        &format!("{removed} of {all} uninstalled"),
        &format!("{removed} von {all} deinstalliert"),
    )
    .to_owned()
}

fn review_leftovers(exec: &Rc<DesktopExec>, armed: &Signal<Option<String>>, id: Option<&str>) {
    if exec.running.with_untracked(|r| *r) || exec.review.is_open() {
        return;
    }
    let entry = {
        let mut stage = exec.bulk.stage.borrow_mut();
        let Stage::Run(run) = &mut *stage else { return };
        if !run.done {
            return;
        }
        let target = match id {
            Some(id) => Some(id.to_owned()),
            None => run.next_leftovers().map(|entry| entry.stable_id.clone()),
        };
        let Some(line) = run.lines.iter_mut().find(|line| {
            Some(&line.entry.stable_id) == target.as_ref() && line.outcome == Outcome::Removed
        }) else {
            return;
        };
        line.reviewed = true;
        line.entry.clone()
    };
    exec.bulk.redraw();
    exec.open_review(entry, armed);
}

fn retry(exec: &Rc<DesktopExec>, query: &Signal<String>, language: &str) {
    let failed = match &*exec.bulk.stage.borrow() {
        Stage::Run(run) if run.done => run.unfinished(),
        _ => return,
    };
    // A changed or missing registration is a different target. Match again.
    let current = exec.data.with_untracked(|data| {
        data.entries
            .iter()
            .filter(|entry| failed.iter().any(|old| old == entry.as_ref()))
            .map(|entry| (**entry).clone())
            .collect::<Vec<_>>()
    });
    open(exec, query, language, current);
}

/// Keyboard steps shared by the page, the action bar and the Actions menu.
/// Returns whether the key belonged to the open review.
pub(crate) fn key(
    exec: &Rc<DesktopExec>,
    query: &Signal<String>,
    armed: &Signal<Option<String>>,
    language: &str,
    event: &zgx::input::InputEvent,
) -> bool {
    use zgx::input::{InputEvent, Key};
    let InputEvent::KeyDown {
        key,
        modifiers,
        repeat,
    } = event
    else {
        return false;
    };
    if !exec.bulk.is_open() || modifiers.alt || modifiers.meta || modifiers.shift {
        return false;
    }
    match (modifiers.control, key) {
        (true, Key::Enter) => {
            if !repeat {
                let approved =
                    matches!(&*exec.bulk.stage.borrow(), Stage::Review(r) if r.approved.is_some());
                if approved {
                    start(exec, query, language);
                } else {
                    approve(exec);
                }
            }
            true
        }
        (false, Key::Escape) => !repeat && exec.bulk.close(),
        (false, Key::Function(2)) => {
            if !repeat {
                review_leftovers(exec, armed, None);
            }
            true
        }
        _ => false,
    }
}

fn plural(count: usize, language: &str) -> &'static str {
    if count == 1 {
        "App"
    } else {
        phrase(language, "apps", "Apps")
    }
}

/// "4 apps", with the English singular in lower case.
fn apps(count: usize, language: &str) -> String {
    let noun = if count == 1 && !language.starts_with("de") {
        "app"
    } else {
        plural(count, language)
    };
    format!("{count} {noun}")
}

fn known_size<'a>(entries: impl Iterator<Item = &'a InstallEntry>) -> String {
    let total = entries
        .filter_map(|entry| entry.size_bytes)
        .fold(0u64, u64::saturating_add);
    if total == 0 {
        String::new()
    } else {
        format!(", {}", format_size(Some(total)))
    }
}

fn note(label: impl Into<String>, ink: u32) -> View {
    text(label.into())
        .text_size(scaled_font(13.))
        .line_height(scaled_font(19.))
        .text_color(rgb(ink))
        .text_wrap(true)
}

/// Choose, approve, uninstall, leftovers. `at` is the current step from zero.
pub(crate) fn steps(items: &[(&str, String)], at: usize) -> View {
    let c = colors();
    let mut list = column().w_full().gap(space::GROUP).role(Role::List);
    for (index, (label, detail)) in items.iter().enumerate() {
        let (ink, fill, edge) = match index.cmp(&at) {
            std::cmp::Ordering::Less => (c.accent, c.accent_soft, c.accent_soft),
            std::cmp::Ordering::Equal => (c.on_accent(), c.accent, c.accent),
            std::cmp::Ordering::Greater => (c.secondary, c.elevated, c.border),
        };
        let marker = row()
            .size(22., 22.)
            .shrink_0()
            .rounded(11.)
            .border(1.)
            .border_color(rgb(edge))
            .bg(c.fill(fill))
            .items_center()
            .justify_center()
            .accessible_hidden()
            .child(if index < at {
                icon("check", ink, 13.)
            } else {
                text((index + 1).to_string())
                    .text_size(11.)
                    .font_weight(600)
                    .text_color(rgb(ink))
            });
        list = list.child(
            row()
                .w_full()
                .items_center()
                .gap(space::GROUP)
                .role(Role::ListItem)
                .accessible_label(format!("{}. {label}: {detail}", index + 1))
                .child(marker)
                .child(
                    text((*label).to_owned())
                        .w(scaled_font(76.))
                        .shrink_0()
                        .text_size(scaled_font(13.))
                        .font_weight(600)
                        .text_color(rgb(if index <= at { c.primary } else { c.secondary })),
                )
                .child(note(detail.clone(), c.secondary).grow().flex_basis(0.)),
        );
    }
    list
}

impl Programs {
    /// The review, progress or result, in place of the program list.
    pub(super) fn bulk(&self, exec: &Rc<DesktopExec>) -> Option<View> {
        let c = colors();
        let stage = exec.bulk.stage.borrow().clone();
        let lang = &*self.language;
        let (title, list, side) = match stage {
            Stage::Closed => return None,
            Stage::Review(review) => {
                let count = review.items.len();
                let mut list = column().w_full().shrink_0();
                for (index, item) in review.items.iter().enumerate() {
                    list = list.child(self.review_line(exec, index, item));
                }
                let ready = review.ready().count();
                let at = if review.approved.is_some() { 2 } else { 1 };
                let mut side = column()
                    .w_full()
                    .gap(space::PANEL)
                    .child(self.restore_point_choice(exec, review.restore_point))
                    .child(promise(
                        "scan-search",
                        self.t("Leftovers after", "Danach die Reste"),
                        self.t(
                            "You choose what to clean, app by app, once every uninstaller is done.",
                            "Sie wählen App für App, was bereinigt wird, sobald alles deinstalliert ist.",
                        ),
                    ))
                    .child(rule())
                    .child(self.bulk_steps(
                        at,
                        &format!(
                            "{}{}",
                            apps(if review.checking() { count } else { ready }, lang),
                            known_size(review.ready().map(|item| &item.entry))
                        ),
                    ));
                if ready < count && !review.checking() {
                    side = side.child(note(
                        phrase(
                            lang,
                            &format!(
                                "{} can't be uninstalled from here and will be left alone.",
                                apps(count - ready, lang)
                            ),
                            &format!(
                                "{} kann hier nicht deinstalliert werden und bleibt unverändert.",
                                apps(count - ready, lang)
                            ),
                        ),
                        c.caution,
                    ));
                }
                (
                    phrase(
                        lang,
                        &format!("Uninstall {}", apps(count, lang)),
                        &format!("{} deinstallieren", apps(count, lang)),
                    )
                    .to_owned(),
                    list,
                    side,
                )
            }
            Stage::Run(run) => {
                let all = run.lines.len();
                // A program that never started isn't finished.
                let ended = run.count(|o| o.finished() && *o != Outcome::NotStarted);
                let removed = run.count(|o| matches!(o, Outcome::Removed | Outcome::Restart));
                let mut list = column().w_full().shrink_0();
                for (index, line) in run.lines.iter().enumerate() {
                    list = list.child(self.run_line(exec, index, line, run.done));
                }
                let mut bar = row().w_full().h(4.).gap(3.).accessible_hidden();
                for line in &run.lines {
                    bar = bar.child(div().grow().flex_basis(0.).h_full().rounded(2.).bg(rgb(
                        match line.outcome {
                            Outcome::Removed => c.safe,
                            Outcome::Running => c.accent,
                            Outcome::Restart | Outcome::Failed(_) => c.caution,
                            Outcome::Waiting | Outcome::NotStarted => c.border,
                        },
                    )));
                }
                let mut side = column()
                    .w_full()
                    .gap(space::PANEL)
                    .child(
                        row()
                            .items_center()
                            .flex_wrap()
                            .gap(space::RELATED)
                            .child(heading(
                                phrase(
                                    lang,
                                    &format!("{ended} of {all}"),
                                    &format!("{ended} von {all}"),
                                ),
                                30.,
                            ))
                            .child(note(
                                if run.done {
                                    self.t("finished", "fertig")
                                } else {
                                    self.t("finished so far", "bisher fertig")
                                },
                                c.secondary,
                            )),
                    )
                    .child(bar)
                    .child(rule())
                    .child(self.bulk_steps(
                        if run.done && removed > 0 { 3 } else { 2 },
                        &apps(all, lang),
                    ));
                if let Some(message) = &run.note {
                    side = side.child(
                        note(plain_note(message, lang), c.caution)
                            .role(Role::Status)
                            .tooltip(message.clone()),
                    );
                }
                if run.count(|o| *o == Outcome::Restart) > 0 {
                    side = side.child(note(
                        self.t(
                            "Windows must restart to finish. Restart before you look for leftovers.",
                            "Windows muss neu starten. Starten Sie neu, bevor Sie nach Resten suchen.",
                        ),
                        c.caution,
                    ));
                }
                let title = if run.done {
                    if run.count(|o| *o == Outcome::NotStarted) == 0 {
                        self.t("Uninstall finished", "Deinstallation fertig")
                    } else {
                        self.t("Uninstall stopped", "Deinstallation angehalten")
                    }
                    .to_owned()
                } else {
                    phrase(
                        lang,
                        &format!("Uninstalling {}", apps(all, lang)),
                        &format!("{} werden deinstalliert", apps(all, lang)),
                    )
                    .to_owned()
                };
                (title, list, side)
            }
        };
        let side = side.child(note(
            self.t(
                "WCleaner can't undo an uninstall. To get an app back, install it again.",
                "WCleaner kann eine Deinstallation nicht rückgängig machen. Installieren Sie die App bei Bedarf neu.",
            ),
            c.secondary,
        ));
        let mut head = row()
            .w_full()
            .shrink_0()
            .items_center()
            .gap(space::GROUP)
            .px(space::SECTION)
            .pt(space::PANEL)
            .pb(space::RELATED)
            .child(
                heading(title, 19.)
                    .id("bulk-title")
                    .role(Role::Status)
                    .text_wrap(true)
                    .grow()
                    .min_w(0.),
            );
        if !exec.bulk.running() {
            let ui = exec.bulk.clone();
            let label = self.t("Back to programs", "Zurück zu den Programmen");
            head = head.child(action(label).id("bulk-back").min_h(36.).on_click(move || {
                ui.close();
            }));
        }
        let left = column()
            .min_w(0.)
            .min_h(0.)
            .grow()
            .flex_basis(0.)
            .child(head)
            .child(
                scroll(exec.bulk.offset.clone())
                    .id("bulk-list")
                    .focusable(true)
                    .accessible_label(
                        self.t("Programs to uninstall", "Zu deinstallierende Programme"),
                    )
                    .focus(move |s| s.outline(2., rgb(c.accent)).outline_offset(-2.))
                    .w_full()
                    .grow()
                    .flex_basis(0.)
                    .min_h(0.)
                    .scrollbar(true)
                    .scrollbar_style(crate::precision::rail())
                    .child(list.px(space::GROUP).pb(space::GROUP)),
            );
        Some(
            row()
                .id("bulk-uninstall")
                .w_full()
                .h_full()
                .min_h(0.)
                .container()
                .child(
                    row()
                        .w_full()
                        .h_full()
                        .min_h(0.)
                        .when_container(narrow(), |s| s.flex_col())
                        .child(left)
                        .child(self.side_pane(side, "bulk-summary")),
                ),
        )
    }

    fn restore_point_choice(&self, exec: &Rc<DesktopExec>, wanted: bool) -> View {
        let c = colors();
        let label = self.t(
            "Create a Windows restore point first",
            "Zuerst einen Wiederherstellungspunkt erstellen",
        );
        let mut mark = row()
            .size(19., 19.)
            .shrink_0()
            .rounded(5.)
            .items_center()
            .justify_center()
            .border(1.)
            .border_color(rgb(if wanted { c.accent } else { c.muted }))
            .bg(rgb(if wanted { c.accent } else { c.surface }));
        if wanted {
            mark = mark.child(icon("check", c.on_accent(), 14.));
        }
        let ui = exec.bulk.clone();
        let status = exec.status.clone();
        button()
            .id("bulk-restore-point")
            .w_full()
            .p(0.)
            .border(0.)
            .bg(rgba(0))
            .items_start()
            .hover(|s| s.bg(rgba(0)))
            .role(Role::CheckBox)
            .checked_when(move || wanted)
            .accessible_label(label)
            .child(
                row()
                    .w_full()
                    .gap(space::GROUP)
                    .items_start()
                    .child(mark)
                    .child(titled(
                        label,
                        if wanted {
                            self.t(
                                "It covers the whole list. If Windows can't make it, nothing starts.",
                                "Er gilt für die ganze Liste. Kann Windows ihn nicht erstellen, startet nichts.",
                            )
                        } else {
                            self.t(
                                "Off. It takes a little longer, and helps if Windows itself has problems afterwards.",
                                "Aus. Dauert etwas länger und hilft, falls Windows danach selbst Probleme hat.",
                            )
                        },
                    )),
            )
            .on_click(move || {
                if ui.set_restore_point(!wanted) && crate::fixture::current().is_none() {
                    let mut settings = wcleaner_core::settings::load_settings();
                    settings.restore_point_before_uninstall = !wanted;
                    if let Err(error) = wcleaner_core::settings::save_settings(&settings) {
                        status.set(error);
                    }
                }
            })
    }

    fn icon_row(&self, entry: &InstallEntry) -> InventoryRow {
        let display_icon = self.exec.as_ref().and_then(|exec| {
            exec.data.with_untracked(|data| {
                data.entries_metadata
                    .get(&entry.stable_id)
                    .and_then(|details| details.display_icon.clone())
            })
        });
        InventoryRow {
            entry: Arc::new(entry.clone()),
            install_date: None,
            website: None,
            update_link: None,
            help_link: None,
            display_icon,
            comment: String::new(),
            is_update: false,
            is_new: false,
            selected: false,
        }
    }

    fn bulk_steps(&self, at: usize, chosen: &str) -> View {
        steps(
            &[
                (self.t("Choose", "Auswählen"), chosen.to_owned()),
                (
                    self.t("Approve", "Freigeben"),
                    self.t("Approving starts nothing", "Startet noch nichts")
                        .to_owned(),
                ),
                (
                    self.t("Uninstall", "Entfernen"),
                    self.t("One app at a time", "Eine App nach der anderen")
                        .to_owned(),
                ),
                (
                    self.t("Leftovers", "Reste"),
                    self.t("Review what stays behind", "Prüfen, was übrig bleibt")
                        .to_owned(),
                ),
            ],
            at,
        )
    }

    fn bulk_line(&self, entry: &InstallEntry, lead: View, detail: View) -> View {
        let c = colors();
        let row_state = self.icon_row(entry);
        row()
            .w_full()
            .shrink_0()
            .min_h(scaled_font(64.).max(64.))
            .items_center()
            .gap(space::GROUP)
            .px(space::RELATED)
            .py(space::RELATED)
            .rounded(10.)
            .child(
                row()
                    .size(24., 24.)
                    .shrink_0()
                    .items_center()
                    .justify_center()
                    .child(lead),
            )
            .child(self.program_icon(&row_state, false))
            .child(
                column()
                    .min_w(0.)
                    .grow()
                    .flex_basis(0.)
                    .gap(2.)
                    .child(
                        text(entry.display_name.clone())
                            .text_size(scaled_font(14.))
                            .font_weight(600)
                            .text_color(rgb(c.primary))
                            .text_wrap(true),
                    )
                    .child(detail),
            )
            .child(
                text(value_or_dash(format_size(entry.size_bytes)))
                    .text_size(scaled_font(13.))
                    .font_weight(500)
                    .text_color(rgb(c.primary))
                    .shrink_0(),
            )
    }

    fn review_line(&self, exec: &Rc<DesktopExec>, index: usize, item: &Item) -> View {
        let c = colors();
        let own_window = self.t("Opens its own window", "Öffnet ein eigenes Fenster");
        let quietly = self.t("Runs quietly", "Läuft ohne Fenster");
        let detail = match &item.check {
            Check::Waiting => note(
                self.t(
                    "Checking its uninstaller",
                    "Deinstallationsprogramm wird geprüft",
                ),
                c.secondary,
            ),
            Check::Ready { quiet, unsigned } => {
                let how = if *quiet { quietly } else { own_window };
                match unsigned {
                    None => note(how, c.secondary),
                    Some(sha256) => row()
                        .w_full()
                        .items_center()
                        .gap(space::TIGHT)
                        .child(icon("shield-alert", c.caution, 14.))
                        .child(
                            note(
                                format!(
                                    "{how}. {}",
                                    self.t(
                                        "Not signed, so check that you trust it",
                                        "Nicht signiert, prüfen Sie, ob Sie ihm vertrauen"
                                    )
                                ),
                                c.caution,
                            )
                            .min_w(0.)
                            .grow()
                            .flex_basis(0.),
                        )
                        .tooltip(format!("SHA-256 {sha256}")),
                }
            }
            Check::Blocked(reason) => note(
                format!("{}: {reason}", self.t("Left out", "Ausgelassen")),
                c.caution,
            ),
        };
        let number = row()
            .size(24., 24.)
            .rounded(12.)
            .bg(c.fill(c.elevated))
            .items_center()
            .justify_center()
            .child(
                text((index + 1).to_string())
                    .text_size(11.)
                    .text_color(rgb(c.secondary)),
            );
        let ui = exec.bulk.clone();
        let id = item.entry.stable_id.clone();
        let state = self.state.clone();
        let label = trf(
            &self.language,
            "programs.deselect-entry",
            &[&item.entry.display_name],
        );
        self.bulk_line(&item.entry, number, detail).child(
            remove_button(label)
                .id(format!("bulk-remove-{id}"))
                .on_click(move || {
                    state.update(|view| {
                        view.selected_ids.remove(&id);
                    });
                    ui.remove(&id);
                }),
        )
    }

    fn run_line(&self, exec: &Rc<DesktopExec>, index: usize, line: &Line, done: bool) -> View {
        let c = colors();
        let (lead, message, ink) = match &line.outcome {
            Outcome::Removed => (
                icon("circle-check", c.safe, 18.),
                self.t("Uninstalled", "Deinstalliert").to_owned(),
                c.secondary,
            ),
            Outcome::Running => (
                icon("clock", c.accent, 18.),
                self.t("Uninstalling", "Wird deinstalliert").to_owned(),
                c.primary,
            ),
            Outcome::Restart => (
                icon("rotate-ccw", c.caution, 18.),
                self.t(
                    "Finishes when Windows restarts",
                    "Wird beim Neustart abgeschlossen",
                )
                .to_owned(),
                c.caution,
            ),
            Outcome::Failed(reason) => {
                let still = self.t(
                    "Not uninstalled. Its uninstaller did not finish",
                    "Nicht deinstalliert. Das Deinstallationsprogramm wurde nicht fertig",
                );
                (
                    icon("shield-alert", c.caution, 18.),
                    if reason.is_empty() {
                        still.to_owned()
                    } else {
                        format!("{still}: {reason}")
                    },
                    c.caution,
                )
            }
            Outcome::NotStarted => (
                icon("minus", c.secondary, 18.),
                self.t(
                    "Not started. Still installed",
                    "Nicht gestartet. Noch installiert",
                )
                .to_owned(),
                c.secondary,
            ),
            Outcome::Waiting => (
                text((index + 1).to_string())
                    .text_size(scaled_font(12.))
                    .text_color(rgb(c.secondary)),
                self.t("Waiting", "Wartet").to_owned(),
                c.secondary,
            ),
        };
        let mut view = self.bulk_line(&line.entry, lead, note(message, ink));
        if line.outcome == Outcome::Running {
            view = view.bg(c.fill(c.hover));
        }
        if done && line.outcome == Outcome::Removed {
            let label = if line.reviewed {
                self.t("Review again", "Erneut prüfen")
            } else {
                self.t("Leftovers", "Reste")
            };
            let id = line.entry.stable_id.clone();
            let armed = self.armed.clone();
            let busy = exec.running.clone();
            let exec = exec.clone();
            view = view.child(
                action(label)
                    .accessible_label(format!("{label}: {}", line.entry.display_name))
                    .min_h(36.)
                    .disabled_when(move || busy.get())
                    .on_click(move || review_leftovers(&exec, &armed, Some(&id))),
            );
        }
        view
    }
}

pub(super) fn remove_button(label: String) -> View {
    let c = colors();
    button()
        .size(30., 30.)
        .shrink_0()
        .p(0.)
        .border(0.)
        .rounded(8.)
        .bg(rgba(0))
        .items_center()
        .justify_center()
        .accessible_label(label)
        .hover(move |s| s.bg(c.fill(c.hover)))
        .focus(move |s| s.outline(2., rgb(c.accent)).outline_offset(-2.))
        .child(icon("x", c.secondary, 15.))
}

fn promise(glyph: &str, title: &str, detail: &str) -> View {
    let c = colors();
    row()
        .w_full()
        .gap(space::GROUP)
        .items_start()
        .child(icon(glyph, c.accent, 18.))
        .child(titled(title, detail))
}

fn titled(title: &str, detail: &str) -> View {
    let c = colors();
    column()
        .grow()
        .flex_basis(0.)
        .min_w(0.)
        .items_start()
        .gap(space::TIGHT)
        .child(
            text(title.to_owned())
                .text_size(scaled_font(13.))
                .font_weight(600)
                .text_color(rgb(c.primary))
                .text_wrap(true),
        )
        .child(note(detail, c.secondary))
}

/// The action bar for Programs: a summary and its buttons.
pub(crate) fn bar(
    exec: &Rc<DesktopExec>,
    query: &Signal<String>,
    armed: &Signal<Option<String>>,
    language: &str,
) -> (String, Vec<View>) {
    let t = |en: &'static str, de: &'static str| phrase(language, en, de);
    let stage = exec.bulk.stage.borrow().clone();
    match stage {
        Stage::Closed => {
            let selected = exec
                .inventory_view
                .with_untracked(|view| view.selected_ids.len());
            let targets = chosen(exec, query);
            let mut buttons = Vec::new();
            let mut summary = targets
                .first()
                .map_or_else(String::new, |entry| entry.display_name.clone());
            if selected > 0 {
                summary = phrase(
                    language,
                    &format!("{selected} selected"),
                    &format!("{selected} ausgewählt"),
                )
                .to_owned();
                if targets.len() < selected {
                    summary = format!("{summary}, {} {}", targets.len(), t("visible", "sichtbar"));
                }
                summary.push_str(&known_size(targets.iter()));
                let view = exec.inventory_view.clone();
                buttons.push(
                    bar_button(t("Clear", "Leeren"), &[], false)
                        .id("bulk-clear")
                        .on_click(move || {
                            view.update(|view| {
                                view.clear_selection();
                            });
                        }),
                );
            }
            let label = if targets.len() > 1 {
                phrase(
                    language,
                    &format!("Review {} uninstalls", targets.len()),
                    &format!("{} Deinstallationen prüfen", targets.len()),
                )
                .to_owned()
            } else {
                t("Review uninstall", "Deinstallation prüfen").to_owned()
            };
            let run = exec.clone();
            let busy = exec.running.clone();
            let query = query.clone();
            let language = language.to_owned();
            buttons.push(
                bar_button(&label, &["Ctrl", "U"], true)
                    .id("bulk-review")
                    .disabled_when({
                        let none = targets.is_empty();
                        move || none || busy.get()
                    })
                    .on_click(move || {
                        open(&run, &query, &language, chosen(&run, &query));
                    }),
            );
            (summary, buttons)
        }
        Stage::Review(review) => {
            let ready = if review.checking() {
                review.items.len()
            } else {
                review.ready().count()
            };
            let approved = review.approved.is_some();
            let run = exec.clone();
            if approved {
                let query = query.clone();
                let lang = language.to_owned();
                let label = phrase(
                    language,
                    &format!("Uninstall {}", apps(ready, language)),
                    &format!("{} deinstallieren", apps(ready, language)),
                )
                .to_owned();
                (
                    t(
                        "Approved. Still nothing has been uninstalled.",
                        "Freigegeben. Es wurde noch nichts deinstalliert.",
                    )
                    .to_owned(),
                    vec![
                        bar_button(&label, &["Ctrl", "Enter"], true)
                            .id("bulk-start")
                            .disabled(!review.can_start(zgx::clock::now()))
                            .on_event(ignore_held_keys)
                            .on_click(move || start(&run, &query, &lang)),
                    ],
                )
            } else {
                let label = phrase(
                    language,
                    &format!(
                        "Approve {} {}",
                        ready,
                        if ready == 1 {
                            "uninstall"
                        } else {
                            "uninstalls"
                        }
                    ),
                    &format!("{ready} freigeben"),
                )
                .to_owned();
                (
                    if review.checking() {
                        t(
                            "Checking each uninstaller. Nothing has been uninstalled.",
                            "Deinstallationsprogramme werden geprüft. Nichts wurde deinstalliert.",
                        )
                    } else {
                        t(
                            "Check the list. Nothing has been uninstalled.",
                            "Prüfen Sie die Liste. Nichts wurde deinstalliert.",
                        )
                    }
                    .to_owned(),
                    vec![
                        bar_button(&label, &["Ctrl", "Enter"], true)
                            .id("bulk-approve")
                            .disabled(!review.can_approve())
                            .on_event(ignore_held_keys)
                            .on_click(move || approve(&run)),
                    ],
                )
            }
        }
        Stage::Run(run) if !run.done => {
            let stopping = run.stop.load(Ordering::Acquire);
            let ended = run.count(Outcome::finished);
            let all = run.lines.len();
            let summary = if stopping {
                t(
                    "Stopping after the current app",
                    "Hält nach der aktuellen App an",
                )
                .to_owned()
            } else if !run.started {
                t(
                    "Creating a restore point first",
                    "Wiederherstellungspunkt wird erstellt",
                )
                .to_owned()
            } else {
                phrase(
                    language,
                    &format!("{ended} of {all} finished"),
                    &format!("{ended} von {all} fertig"),
                )
                .to_owned()
            };
            let ui = exec.bulk.clone();
            (
                summary,
                vec![
                    bar_button(
                        if run.started {
                            t("Stop after this app", "Nach dieser App anhalten")
                        } else {
                            t("Stop before the first app", "Vor der ersten App anhalten")
                        },
                        &[],
                        true,
                    )
                    .id("bulk-stop")
                    .disabled(stopping)
                    .on_click(move || ui.stop()),
                ],
            )
        }
        Stage::Run(run) => {
            let mut buttons = Vec::new();
            if !run.unfinished().is_empty() {
                let exec = exec.clone();
                let query = query.clone();
                let lang = language.to_owned();
                let busy = exec.running.clone();
                buttons.push(
                    bar_button(t("Try again", "Erneut versuchen"), &[], false)
                        .id("bulk-retry")
                        .disabled_when(move || busy.get())
                        .on_click(move || retry(&exec, &query, &lang)),
                );
            }
            let ui = exec.bulk.clone();
            if run.next_leftovers().is_some() {
                let exec = exec.clone();
                let armed = armed.clone();
                let busy = exec.running.clone();
                buttons.push(
                    bar_button(t("Review leftovers", "Reste prüfen"), &["F2"], true)
                        .id("bulk-leftovers")
                        .disabled_when(move || busy.get())
                        .on_click(move || review_leftovers(&exec, &armed, None)),
                );
            } else {
                buttons.push(
                    bar_button(t("Done", "Fertig"), &["Esc"], true)
                        .id("bulk-done")
                        .on_click(move || {
                            ui.close();
                        }),
                );
            }
            (finished_summary(&run, language), buttons)
        }
    }
}

/// Entries for the Actions menu. They repeat what the page already offers.
pub(crate) fn menu(
    exec: &Rc<DesktopExec>,
    query: &Signal<String>,
    armed: &Signal<Option<String>>,
    language: &str,
) -> Vec<Action> {
    let t = |en: &'static str, de: &'static str| phrase(language, en, de);
    let mut menu = Vec::new();
    if exec.bulk.is_open() {
        if !exec.bulk.running() {
            let ui = exec.bulk.clone();
            menu.push(
                Action::new(
                    "chevron-left",
                    t("Back to programs", "Zurück zu den Programmen"),
                    move || {
                        ui.close();
                    },
                )
                .keys(&["Esc"]),
            );
        }
        return menu;
    }
    let targets = chosen(exec, query);
    if !targets.is_empty() {
        let label = if let [one] = targets.as_slice() {
            phrase(
                language,
                &format!("Review uninstall of {}", one.display_name),
                &format!("Deinstallation von {} prüfen", one.display_name),
            )
            .to_owned()
        } else {
            phrase(
                language,
                &format!("Review {} uninstalls", targets.len()),
                &format!("{} Deinstallationen prüfen", targets.len()),
            )
            .to_owned()
        };
        let run = exec.clone();
        let search = query.clone();
        let lang = language.to_owned();
        menu.push(
            Action::new("trash-2", label, move || {
                open(&run, &search, &lang, chosen(&run, &search));
            })
            .keys(&["Ctrl", "U"]),
        );
    }
    if let Some(entry) = current_detail(exec, query) {
        let label = phrase(
            language,
            &format!("Review leftovers of {}", entry.display_name),
            &format!("Reste von {} prüfen", entry.display_name),
        )
        .to_owned();
        let exec = exec.clone();
        let armed = armed.clone();
        menu.push(
            Action::new("scan-search", label, move || {
                if is_current(&exec, &entry) {
                    exec.open_review(entry.clone(), &armed);
                }
            })
            .keys(&["F2"]),
        );
    }
    let selected = exec
        .inventory_view
        .with_untracked(|view| view.selected_ids.len());
    if selected > 0 {
        let view = exec.inventory_view.clone();
        menu.push(Action::new(
            "x",
            t("Clear selection", "Auswahl löschen"),
            move || {
                view.update(|view| {
                    view.clear_selection();
                });
            },
        ));
    }
    for (glyph, label, mode) in [
        (
            "layout-grid",
            t("Show as cards", "Als Karten anzeigen"),
            InventoryViewMode::Icons,
        ),
        (
            "list-checks",
            t("Show as list", "Als Liste anzeigen"),
            InventoryViewMode::Details,
        ),
    ] {
        if exec
            .inventory_view
            .with_untracked(|view| view.view_mode != mode)
        {
            let view = exec.inventory_view.clone();
            let status = exec.status.clone();
            menu.push(Action::new(glyph, label, move || {
                mutate_view_state(&view, &status, true, |view| view.view_mode = mode);
            }));
        }
    }
    menu
}

/// Holding Enter on a button must not walk through two steps.
pub(crate) fn ignore_held_keys(cx: &mut EventContext) {
    if matches!(
        &cx.event,
        zgx::input::InputEvent::KeyDown { repeat: true, .. }
    ) {
        cx.prevent_default();
        cx.stop_propagation();
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::programs::tests::entry;

    fn item(id: &str, check: Check) -> Item {
        Item {
            entry: entry(id),
            check,
        }
    }

    fn ready() -> Check {
        Check::Ready {
            quiet: true,
            unsigned: None,
        }
    }

    fn ui(runtime: &zgx::reactive::Runtime, items: Vec<Item>) -> BulkUi {
        let ui = BulkUi::new(runtime.signal(0), runtime.signal(0.));
        *ui.stage.borrow_mut() = Stage::Review(Review {
            id: 1,
            scope: Scope {
                revision: 4,
                query: String::new(),
            },
            items,
            restore_point: false,
            approved: None,
        });
        ui
    }

    fn review(ui: &BulkUi) -> Review {
        match &*ui.stage.borrow() {
            Stage::Review(review) => review.clone(),
            _ => panic!("no review is open"),
        }
    }

    #[test]
    fn approval_waits_for_every_check_and_covers_only_programs_that_can_run() {
        let runtime = zgx::reactive::Runtime::new();
        let ui = ui(
            &runtime,
            vec![
                item("one", Check::Waiting),
                item("two", ready()),
                item("three", Check::Waiting),
            ],
        );
        assert!(!ui.approve(), "one uninstaller is still unknown");
        let unsigned = Check::Ready {
            quiet: false,
            unsigned: Some("ab".into()),
        };
        // A late answer for an earlier list changes nothing.
        ui.checked(0, vec![("one".into(), ready())]);
        assert!(review(&ui).checking());
        ui.checked(
            1,
            vec![
                ("one".into(), unsigned),
                ("three".into(), Check::Blocked("no command".into())),
            ],
        );
        assert!(ui.approve());
        let job = review(&ui).job();
        let ids = job.iter().map(|t| t.entry.stable_id.as_str());
        assert_eq!(ids.collect::<Vec<_>>(), ["one", "two"]);
        assert_eq!(job[0].unsigned.as_deref(), Some("ab"));
        assert_eq!(job[1].unsigned, None);
    }

    #[test]
    fn a_restore_point_is_a_choice_and_changing_it_takes_the_approval_back() {
        use wcleaner_engine::RestorePointFallbackPolicy::{NotRequested, RequireVerifiedNew};
        assert!(!wcleaner_core::settings::UiSettings::default().restore_point_before_uninstall);
        assert_eq!(crate::restore_point_policy(false), NotRequested);
        assert_eq!(crate::restore_point_policy(true), RequireVerifiedNew);
        let runtime = zgx::reactive::Runtime::new();
        let ui = ui(&runtime, vec![item("one", ready())]);
        assert!(ui.approve());
        assert!(ui.set_restore_point(true));
        let review = review(&ui);
        assert!(review.restore_point && review.approved.is_none());
    }

    #[test]
    fn approving_starts_nothing_and_a_double_click_cannot_start_either() {
        let runtime = zgx::reactive::Runtime::new();
        let ui = ui(&runtime, vec![item("one", ready())]);
        let now = Instant::now();
        assert!(!review(&ui).can_start(now), "not approved");
        assert!(ui.approve());
        assert!(matches!(&*ui.stage.borrow(), Stage::Review(_)));
        let at = review(&ui).approved.unwrap();
        assert!(!review(&ui).can_start(at));
        assert!(!review(&ui).can_start(at + START_PAUSE / 2));
        assert!(review(&ui).can_start(at + START_PAUSE));
        assert!(!ui.approve(), "it is already approved");
    }

    #[test]
    fn changing_the_list_takes_approval_back() {
        let runtime = zgx::reactive::Runtime::new();
        let ui = ui(&runtime, vec![item("one", ready()), item("two", ready())]);
        assert!(ui.approve());
        ui.remove("one");
        assert!(review(&ui).approved.is_none());
        assert_eq!(review(&ui).job().len(), 1);
        ui.remove("two");
        assert!(!ui.is_open(), "an empty list has nothing to approve");
    }

    #[test]
    fn leaving_searching_or_a_new_inventory_closes_the_review() {
        let runtime = zgx::reactive::Runtime::new();
        for (module, query, revision, open) in [
            (DesktopModule::Programs, "", 4, true),
            (DesktopModule::Home, "", 4, false),
            (DesktopModule::Programs, "x", 4, false),
            (DesktopModule::Programs, "", 5, false),
        ] {
            let ui = ui(&runtime, vec![item("one", ready())]);
            assert!(ui.approve());
            ui.invalidate(&module, query, revision);
            assert_eq!(ui.is_open(), open);
        }
    }

    fn run(ids: &[&str]) -> Run {
        Run {
            lines: ids
                .iter()
                .map(|id| Line {
                    entry: entry(id),
                    outcome: Outcome::Waiting,
                    reviewed: false,
                })
                .collect(),
            stop: Arc::default(),
            started: true,
            done: false,
            note: None,
        }
    }

    fn outcomes(run: &Run) -> Vec<Outcome> {
        run.lines.iter().map(|line| line.outcome.clone()).collect()
    }

    #[test]
    fn results_come_from_the_journal_and_a_stop_is_never_reported_as_removed() {
        let record = |id: &str, state: &str, payload: &str| wcleaner_storage::OperationItemRecord {
            item_key: id.into(),
            state: state.into(),
            target_json: serde_json::to_string(
                &wcleaner_core::install_entry_target_allowing_unsigned(&entry(id), None),
            )
            .unwrap(),
            payload_json: payload.into(),
            updated_epoch_seconds: 0,
        };
        let mut job = run(&["a", "b", "c", "d"]);
        job.finish(Ok(Finished {
            // The journal's order is not the order on screen.
            states: item_states(&[
                record("d", "pending", "{}"),
                record("b", "failed", r#"{"error":"exit code 1602"}"#),
                record("a", "completed", "{}"),
            ]),
            pending_restart: false,
        }));
        assert_eq!(
            outcomes(&job),
            [
                Outcome::Removed,
                Outcome::Failed("exit code 1602".into()),
                Outcome::NotStarted,
                Outcome::NotStarted,
            ]
        );
        assert_eq!(finished_summary(&job, "en"), "1 of 4 uninstalled");
        assert_eq!(job.next_leftovers().unwrap().stable_id, "a");
        assert_eq!(job.unfinished().len(), 3);
    }

    #[test]
    fn a_pending_restart_blocks_leftovers_for_that_program_only() {
        let mut job = run(&["a", "b", "c"]);
        job.finish(Ok(Finished {
            states: vec![
                ("a".into(), Outcome::Removed),
                ("b".into(), Outcome::Removed),
            ],
            pending_restart: true,
        }));
        assert_eq!(
            outcomes(&job),
            [Outcome::Removed, Outcome::Restart, Outcome::NotStarted]
        );
        job.lines[0].reviewed = true;
        assert!(job.next_leftovers().is_none());
    }

    #[test]
    fn a_refused_restore_point_leaves_every_program_not_started() {
        let mut job = run(&["a", "b"]);
        job.finish(Err("restore point unavailable".into()));
        assert_eq!(outcomes(&job), [Outcome::NotStarted, Outcome::NotStarted]);
        assert_eq!(job.note.as_deref(), Some("restore point unavailable"));
        assert!(
            plain_note("restore point preflight failed; x", "en")
                .contains("nothing was uninstalled")
        );
        assert_eq!(plain_note("Another error", "en"), "Another error");
        let mut broken = run(&["a", "b"]);
        broken.lines[0].outcome = Outcome::Running;
        broken.finish(Err("worker disconnected".into()));
        assert_eq!(
            outcomes(&broken),
            [Outcome::Failed(String::new()), Outcome::NotStarted],
            "an unknown ending is not a success"
        );
    }
}
