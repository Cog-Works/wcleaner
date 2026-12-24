#![cfg_attr(not(debug_assertions), windows_subsystem = "windows")]

mod actions;
mod fixture;
mod fixture_tree;
mod help_content;
mod leftovers;
mod list_export;
mod motion;
mod picker;
mod precision;
mod precision_cleanup;
mod precision_modules;
mod programs;
mod support;
mod updates;

use precision_modules::*;
use std::{
    cell::RefCell,
    collections::BTreeMap,
    io::Read as _,
    rc::Rc,
    sync::{
        Arc,
        atomic::{AtomicBool, Ordering},
    },
    time::Duration,
};

use wcleaner_core::resources::{tr, trf};
use wcleaner_core::{AccountScope, InstallEntry, InstallKind, RegistryView};

use zgx::background::BackgroundPool;

use zgx::compose::prelude::*;

use zgx::frame::FrameClock;

use zgx::reactive::Signal;

use zgx_desktop::{Application, TaskSpawner, WindowOptions};

#[derive(Clone, Debug, Eq, PartialEq)]

enum DesktopModule {
    Home,

    Programs,

    Hunter,

    WindowsApps,

    OperationHistory,

    BrowserExtensions,

    BrowserCleaner,

    Backups,

    JunkFiles,

    Tools,

    Autoruns,

    TraceLogs,

    Settings,
}

/// Keyboard-shortcut actions: Ctrl+1..Ctrl+0 and the reference module
/// accelerators switch modules, F5/Ctrl+R refreshes inventories. Actions
/// bubble from the root keymap; unhandled keystrokes fall through to focus
/// navigation unchanged.
struct SwitchModuleAction(DesktopModule);

struct RefreshInventoryAction;

struct OpenActionsAction;

struct ToggleHelpAction;

struct FocusSearchAction;

struct CloseApplicationAction;

struct InstallProgramsAction;

#[derive(Clone, Default)]

struct JunkInventory {
    rows: Vec<wcleaner_scanner::FileCandidate>,

    eligible_bytes: u64,

    issue_count: usize,

    protected_documents_excluded: usize,

    retained_bytes: u64,

    truncated: bool,

    automatic_targets: Vec<wcleaner_core::CleanupTarget>,

    target_seed: String,
}

impl JunkInventory {
    fn empty() -> Self {
        Self {
            rows: Vec::new(),

            eligible_bytes: 0,

            issue_count: 0,

            protected_documents_excluded: 0,

            retained_bytes: 0,

            truncated: false,

            automatic_targets: Vec::new(),

            target_seed: String::new(),
        }
    }
}

#[derive(Clone)]

struct DesktopData {
    revision: u64,

    entries: Rc<Vec<Arc<InstallEntry>>>,

    entries_metadata: Rc<BTreeMap<String, wcleaner_core::inventory_view::InventoryEntryMetadata>>,

    inventory_error: Option<String>,

    inventory_merge: wcleaner_core::inventory_view::InventoryMergeSummary,

    tools: Rc<Vec<wcleaner_windows::WindowsToolStatus>>,

    tools_error: Option<String>,

    autoruns: Rc<Vec<wcleaner_windows::StartupEntry>>,

    services: Rc<Vec<wcleaner_windows::ServiceEntry>>,

    scheduled_tasks: Rc<Vec<wcleaner_windows::ScheduledTaskEntry>>,

    browser_inventory: Rc<wcleaner_browser::BrowserInventoryReport>,

    backup_rows: Rc<Vec<BackupRow>>,

    junk_inventory: Rc<JunkInventory>,

    hunter_windows: Rc<Vec<wcleaner_windows::HunterWindowIdentity>>,

    windows_apps: Rc<Vec<wcleaner_windows::StoreAppEntry>>,

    privacy_rows: Rc<Vec<BrowserPrivacyRow>>,

    operation_history: Rc<Vec<wcleaner_storage::OperationHistoryRecord>>,

    operation_history_error: Option<String>,

    trace_logs: Rc<Vec<wcleaner_trace_library::TraceLogSummary>>,

    trace_logs_error: Option<String>,
}

impl PartialEq for DesktopData {
    fn eq(&self, other: &Self) -> bool {
        self.revision == other.revision
    }
}

impl DesktopData {
    fn empty() -> Self {
        Self {
            revision: 0,

            entries: Rc::new(Vec::new()),

            entries_metadata: Rc::new(BTreeMap::new()),

            inventory_error: None,

            inventory_merge: wcleaner_core::inventory_view::InventoryMergeSummary::default(),

            tools: Rc::new(Vec::new()),

            tools_error: None,

            autoruns: Rc::new(Vec::new()),

            services: Rc::new(Vec::new()),

            scheduled_tasks: Rc::new(Vec::new()),

            browser_inventory: Rc::new(wcleaner_browser::BrowserInventoryReport::default()),

            backup_rows: Rc::new(Vec::new()),

            junk_inventory: Rc::new(JunkInventory::empty()),

            hunter_windows: Rc::new(Vec::new()),

            windows_apps: Rc::new(Vec::new()),

            privacy_rows: Rc::new(Vec::new()),

            operation_history: Rc::new(Vec::new()),

            operation_history_error: None,

            trace_logs: Rc::new(Vec::new()),

            trace_logs_error: None,
        }
    }
}

#[derive(Default)]
struct DesktopDataLoad {
    entries: Vec<InstallEntry>,

    entries_metadata: BTreeMap<String, wcleaner_core::inventory_view::InventoryEntryMetadata>,

    inventory_error: Option<String>,

    tools: Vec<wcleaner_windows::WindowsToolStatus>,

    tools_error: Option<String>,

    autoruns: Vec<wcleaner_windows::StartupEntry>,

    services: Vec<wcleaner_windows::ServiceEntry>,

    scheduled_tasks: Vec<wcleaner_windows::ScheduledTaskEntry>,

    browser_inventory: wcleaner_browser::BrowserInventoryReport,

    backup_rows: Vec<BackupRow>,

    junk_inventory: JunkInventory,

    hunter_windows: Vec<wcleaner_windows::HunterWindowIdentity>,

    windows_apps: Vec<wcleaner_windows::StoreAppEntry>,

    operation_history: Vec<wcleaner_storage::OperationHistoryRecord>,

    operation_history_error: Option<String>,

    trace_logs: Vec<wcleaner_trace_library::TraceLogSummary>,

    trace_logs_error: Option<String>,

    privacy_rows: Vec<BrowserPrivacyRow>,

    secondary_pending: bool,
}

#[derive(Default)]
struct DesktopSecondaryLoad {
    tools: Vec<wcleaner_windows::WindowsToolStatus>,

    tools_error: Option<String>,

    autoruns: Vec<wcleaner_windows::StartupEntry>,

    services: Vec<wcleaner_windows::ServiceEntry>,

    scheduled_tasks: Vec<wcleaner_windows::ScheduledTaskEntry>,

    browser_inventory: wcleaner_browser::BrowserInventoryReport,

    backup_rows: Vec<BackupRow>,

    junk_inventory: JunkInventory,

    windows_apps: Vec<wcleaner_windows::StoreAppEntry>,

    operation_history: Vec<wcleaner_storage::OperationHistoryRecord>,

    operation_history_error: Option<String>,

    trace_logs: Vec<wcleaner_trace_library::TraceLogSummary>,

    trace_logs_error: Option<String>,

    privacy_rows: Vec<BrowserPrivacyRow>,
}

enum DesktopLoadOutcome {
    Loaded(Box<DesktopDataLoad>),

    Cancelled,
}

fn load_trace_log_summaries() -> (Vec<wcleaner_trace_library::TraceLogSummary>, Option<String>) {
    match wcleaner_trace_library::TraceLibrary::new(desktop_trace_library_root()).list() {
        Ok(logs) => (logs, None),
        Err(error) => (Vec::new(), Some(error.to_string())),
    }
}

fn load_browser_privacy_rows(cancel: Arc<AtomicBool>) -> Vec<BrowserPrivacyRow> {
    let mut rows = Vec::new();
    for root in wcleaner_windows::browser_profile_roots_for_current_user() {
        if cancel.load(Ordering::Acquire) {
            return rows;
        }
        let categories: Vec<&'static str> = match root.browser {
            wcleaner_browser::BrowserKind::Firefox => vec!["history", "cookies", "cache"],
            wcleaner_browser::BrowserKind::Chrome
            | wcleaner_browser::BrowserKind::Edge
            | wcleaner_browser::BrowserKind::Opera => vec!["history", "cookies", "cache"],
            wcleaner_browser::BrowserKind::InternetExplorer => vec![],
        };
        let running = !wcleaner_windows::browser_processes_running(&root.browser).is_empty();
        for category in categories {
            let Ok(path) = wcleaner_windows::browser_privacy_category_path(&root, category) else {
                continue;
            };
            if !path.exists() {
                continue;
            }
            let Ok(targets) =
                wcleaner_windows::browser_privacy_category_cleanup_targets(&root, category, &path)
            else {
                continue;
            };
            let category_root = wcleaner_core::normalize_path(&path.to_string_lossy());
            let category_root_prefix = format!("{category_root}\\");
            let mut scan_roots = vec![wcleaner_scanner::FileScanRoot::owned_install_path(
                &path,
                "browser privacy category",
            )];
            for target_path in targets.iter().filter_map(|target| match target {
                wcleaner_core::CleanupTarget::File { path }
                | wcleaner_core::CleanupTarget::Directory { path } => Some(path),
                _ => None,
            }) {
                let normalized = wcleaner_core::normalize_path(target_path);
                if normalized != category_root && !normalized.starts_with(&category_root_prefix) {
                    scan_roots.push(wcleaner_scanner::FileScanRoot::owned_install_path(
                        target_path,
                        "browser privacy category",
                    ));
                }
            }
            let report = wcleaner_scanner::scan_file_roots(&wcleaner_scanner::FileScanOptions {
                roots: scan_roots,
                intensity: wcleaner_core::ScanIntensity::Safe,
                custom_exclusions: Vec::new(),
                max_depth: 6,
                max_entries: 5_000,
                cancel_after_entries: None,
                cancel_requested: Some(cancel.clone()),
            });
            rows.push(BrowserPrivacyRow {
                browser: format!("{:?}", root.browser),
                profile_id: root.profile_id.clone(),
                category,
                path: path.display().to_string(),
                entries: report.candidates.len(),
                reclaimable_bytes: wcleaner_scanner::total_reclaimable_bytes(&report),
                browser_running: running,
            });
        }
    }
    rows
}

fn inventory_entries_metadata(
    entries: &[InstallEntry],
    cancel: &AtomicBool,
) -> Option<BTreeMap<String, wcleaner_core::inventory_view::InventoryEntryMetadata>> {
    let mut metadata = BTreeMap::new();
    for entry in entries {
        if cancel.load(Ordering::Acquire) {
            return None;
        }
        let details = wcleaner_windows::program_inventory_metadata(entry);
        metadata.insert(
            entry.stable_id.clone(),
            wcleaner_core::inventory_view::InventoryEntryMetadata {
                display_icon: details.display_icon,
                install_date: details.install_date,
                website: details.website,
                update_link: details.update_link,
                help_link: details.help_link,
            },
        );
    }
    Some(metadata)
}

fn load_desktop_data(cancel: Arc<AtomicBool>) -> DesktopLoadOutcome {
    if cancel.load(Ordering::Acquire) {
        return DesktopLoadOutcome::Cancelled;
    }

    // Fixture programs must not trigger secondary discovery (browser profiles,
    // startup items, junk, Store apps, window titles or operation history).
    fixture::inventory(
        fixture::current(),
        || load_primary_live_desktop_data(cancel),
        |rows| DesktopLoadOutcome::Loaded(Box::new(fixture_inventory(rows))),
    )
    .unwrap_or(DesktopLoadOutcome::Cancelled)
}

fn load_primary_live_desktop_data(cancel: Arc<AtomicBool>) -> DesktopLoadOutcome {
    let (entries, inventory_error) = inventory_entries();
    let Some(entries_metadata) = inventory_entries_metadata(&entries, &cancel) else {
        return DesktopLoadOutcome::Cancelled;
    };

    if cancel.load(Ordering::Acquire) {
        return DesktopLoadOutcome::Cancelled;
    }

    let hunter_windows = wcleaner_windows::enumerate_hunter_window_identities(&entries);

    if cancel.load(Ordering::Acquire) {
        return DesktopLoadOutcome::Cancelled;
    }

    DesktopLoadOutcome::Loaded(Box::new(DesktopDataLoad {
        entries,
        entries_metadata,
        inventory_error,
        hunter_windows,
        secondary_pending: true,
        ..Default::default()
    }))
}

fn load_secondary_live_desktop_data(cancel: Arc<AtomicBool>) -> Option<DesktopSecondaryLoad> {
    let (tools, tools_error) = wcleaner_windows::windows_tools_status_or_builtin();

    if cancel.load(Ordering::Acquire) {
        return None;
    }

    let autoruns = wcleaner_windows::enumerate_startup_entries();

    if cancel.load(Ordering::Acquire) {
        return None;
    }

    let (services, scheduled_tasks) = if std::env::args().any(|arg| arg == "--smoke-test") {
        (Vec::new(), Vec::new())
    } else {
        wcleaner_windows::enumerate_services_and_tasks().unwrap_or_default()
    };

    if cancel.load(Ordering::Acquire) {
        return None;
    }

    let browser_inventory = wcleaner_windows::browser_inventory_for_current_user();

    if cancel.load(Ordering::Acquire) {
        return None;
    }

    let backup_rows = load_backup_rows();

    if cancel.load(Ordering::Acquire) {
        return None;
    }

    let junk_inventory = load_junk_inventory(cancel.clone());

    if cancel.load(Ordering::Acquire) {
        return None;
    }

    let windows_apps = wcleaner_windows::discover_store_apps().unwrap_or_default();

    if cancel.load(Ordering::Acquire) {
        return None;
    }

    let (operation_history, operation_history_error) = load_operation_history();

    if cancel.load(Ordering::Acquire) {
        return None;
    }

    let (trace_logs, trace_logs_error) = load_trace_log_summaries();

    if cancel.load(Ordering::Acquire) {
        return None;
    }

    let privacy_rows = load_browser_privacy_rows(cancel.clone());
    if cancel.load(Ordering::Acquire) {
        return None;
    }
    Some(DesktopSecondaryLoad {
        tools,
        tools_error,
        autoruns,
        services,
        scheduled_tasks,
        browser_inventory,
        backup_rows,
        junk_inventory,
        windows_apps,
        operation_history,
        operation_history_error,
        trace_logs,
        trace_logs_error,
        privacy_rows,
    })
}

impl DesktopData {
    fn loaded(
        loaded: Box<DesktopDataLoad>,
        revision: u64,
        previous_entries: &[Arc<InstallEntry>],
        previous_entries_metadata: &BTreeMap<
            String,
            wcleaner_core::inventory_view::InventoryEntryMetadata,
        >,
    ) -> Self {
        // A discovery failure is not an empty inventory. Keep the last good
        // program rows and metadata untouched while other modules still refresh.
        let (entries, entries_metadata, inventory_merge) = if loaded.inventory_error.is_some() {
            (
                previous_entries.to_vec(),
                previous_entries_metadata.clone(),
                wcleaner_core::inventory_view::InventoryMergeSummary::default(),
            )
        } else {
            let (entries, summary) = wcleaner_core::inventory_view::merge_inventory_shared(
                previous_entries,
                loaded.entries,
            );
            (entries, loaded.entries_metadata, summary)
        };
        Self {
            revision,

            entries: Rc::new(entries),

            entries_metadata: Rc::new(entries_metadata),

            inventory_error: loaded.inventory_error,

            inventory_merge,

            tools: Rc::new(loaded.tools),

            tools_error: loaded.tools_error,

            autoruns: Rc::new(loaded.autoruns),

            services: Rc::new(loaded.services),

            scheduled_tasks: Rc::new(loaded.scheduled_tasks),

            browser_inventory: Rc::new(loaded.browser_inventory),

            backup_rows: Rc::new(loaded.backup_rows),

            junk_inventory: Rc::new(loaded.junk_inventory),

            hunter_windows: Rc::new(loaded.hunter_windows),

            windows_apps: Rc::new(loaded.windows_apps),

            privacy_rows: Rc::new(loaded.privacy_rows),

            operation_history: Rc::new(loaded.operation_history),

            operation_history_error: loaded.operation_history_error,

            trace_logs: Rc::new(loaded.trace_logs),

            trace_logs_error: loaded.trace_logs_error,
        }
    }

    fn with_secondary(&self, secondary: DesktopSecondaryLoad, revision: u64) -> Self {
        Self {
            revision,
            entries: Rc::clone(&self.entries),
            entries_metadata: Rc::clone(&self.entries_metadata),
            inventory_error: self.inventory_error.clone(),
            inventory_merge: self.inventory_merge,
            tools: Rc::new(secondary.tools),
            tools_error: secondary.tools_error,
            autoruns: Rc::new(secondary.autoruns),
            services: Rc::new(secondary.services),
            scheduled_tasks: Rc::new(secondary.scheduled_tasks),
            browser_inventory: Rc::new(secondary.browser_inventory),
            backup_rows: Rc::new(secondary.backup_rows),
            junk_inventory: Rc::new(secondary.junk_inventory),
            hunter_windows: Rc::clone(&self.hunter_windows),
            windows_apps: Rc::new(secondary.windows_apps),
            privacy_rows: Rc::new(secondary.privacy_rows),
            operation_history: Rc::new(secondary.operation_history),
            operation_history_error: secondary.operation_history_error,
            trace_logs: Rc::new(secondary.trace_logs),
            trace_logs_error: secondary.trace_logs_error,
        }
    }
}

fn combine_operation_refresh_status(
    operation_status: Option<&str>,
    refresh_status: String,
) -> String {
    match operation_status.filter(|status| !status.trim().is_empty()) {
        // The result of the operation is the news. An ordinary refresh after
        // it isn't, and the counts read like part of the result.
        Some(operation)
            if refresh_status.is_empty() || actions::routine_status(&refresh_status) =>
        {
            operation.to_string()
        }
        Some(operation) if operation.ends_with('.') => format!("{operation} {refresh_status}"),
        Some(operation) => format!("{operation}; {refresh_status}"),
        None => refresh_status,
    }
}

fn start_desktop_inventory_load(
    pool: &BackgroundPool,

    tasks: &TaskSpawner,

    desktop_data: Signal<DesktopData>,

    inventory_status: Signal<String>,

    scan_running: Signal<bool>,

    inventory_view: Signal<wcleaner_core::inventory_view::InventoryViewState>,

    cancel_state: Rc<RefCell<Option<Arc<AtomicBool>>>>,
) {
    start_desktop_inventory_load_with_operation_status(
        pool,
        tasks,
        desktop_data,
        inventory_status,
        scan_running,
        inventory_view,
        cancel_state,
        None,
    );
}

#[allow(clippy::too_many_arguments)]
fn start_desktop_inventory_load_with_operation_status(
    pool: &BackgroundPool,

    tasks: &TaskSpawner,

    desktop_data: Signal<DesktopData>,

    inventory_status: Signal<String>,

    scan_running: Signal<bool>,

    inventory_view: Signal<wcleaner_core::inventory_view::InventoryViewState>,

    cancel_state: Rc<RefCell<Option<Arc<AtomicBool>>>>,

    operation_status: Option<String>,
) {
    if scan_running.with_untracked(|running| *running) {
        return;
    }

    scan_running.set(true);

    if let Some(previous) = cancel_state.borrow_mut().take() {
        previous.store(true, Ordering::Release);
    }

    let language = fixture::live(wcleaner_core::settings::load_settings).language;

    inventory_status.set(combine_operation_refresh_status(
        operation_status.as_deref(),
        wcleaner_core::resources::tr(&language, "status.inventory-loading"),
    ));

    let cancel = Arc::new(AtomicBool::new(false));

    *cancel_state.borrow_mut() = Some(cancel.clone());

    let worker_cancel = cancel.clone();

    match pool.spawn(move || load_desktop_data(worker_cancel)) {
        Ok(job) => {
            let data_result = desktop_data;

            let status_result = inventory_status.clone();

            let running_result = scan_running.clone();

            let completion_cancel = cancel.clone();

            let completion_state = cancel_state.clone();

            let view_state_result = inventory_view.clone();

            let secondary_pool = pool.clone();

            let secondary_tasks = tasks.clone();

            tasks.spawn(async move {
                let outcome = job.await;
                let combine_status = |refresh_status: String| {
                    combine_operation_refresh_status(operation_status.as_deref(), refresh_status)
                };

                let is_current = completion_state
                    .borrow()
                    .as_ref()
                    .is_some_and(|active| Arc::ptr_eq(active, &completion_cancel));

                if !is_current {
                    return;
                }

                completion_state.borrow_mut().take();

                running_result.set(false);

                if completion_cancel.load(Ordering::Acquire) {
                    let language = fixture::live(wcleaner_core::settings::load_settings).language;
                    status_result.set(combine_status(wcleaner_core::resources::tr(
                        &language,
                        "status.inventory-cancelled",
                    )));

                    return;
                }

                match outcome {
                    Ok(DesktopLoadOutcome::Loaded(loaded)) => {
                        let secondary_pending = loaded.secondary_pending;
                        let now = std::time::SystemTime::now()
                            .duration_since(std::time::UNIX_EPOCH)
                            .unwrap_or_default()
                            .as_secs();
                        let mut view_save_error = None;
                        if loaded.inventory_error.is_none() {
                            let changed = view_state_result.update(|state| {
                                state.observe_inventory(&loaded.entries, now);
                            });
                            if changed && fixture::current().is_none() {
                                view_save_error = view_state_result
                                    .with_untracked(|state| {
                                        programs::queue_inventory_view_state_save(state.clone())
                                    })
                                    .err();
                            }
                        }
                        let (previous_entries, previous_entries_metadata, was_initial, revision) =
                            data_result.with_untracked(|data| {
                                (
                                    data.entries.clone(),
                                    data.entries_metadata.clone(),
                                    data.revision == 0,
                                    data.revision + 1,
                                )
                            });
                        let discovery_error = loaded.inventory_error.clone();
                        data_result.set(DesktopData::loaded(
                            loaded,
                            revision,
                            &previous_entries,
                            &previous_entries_metadata,
                        ));

                        if let Some(error) = discovery_error {
                            status_result.set(combine_status(format!(
                                "Inventory discovery failed: {error}; no program rows were changed"
                            )));
                        } else if let Some(error) = view_save_error {
                            status_result.set(combine_status(format!(
                                "Inventory loaded, but new-install view state was not saved: {error}"
                            )));
                        } else if was_initial {
                            status_result.set(combine_status(String::new()));
                        } else {
                            let summary =
                                data_result.with_untracked(|data| data.inventory_merge);
                            status_result.set(combine_status(format!(
                                "Inventory refreshed incrementally: +{} added, ~{} changed, -{} removed, {} unchanged",
                                summary.added, summary.changed, summary.removed, summary.unchanged
                            )));
                        }
                        if secondary_pending {
                            let secondary_cancel = Arc::new(AtomicBool::new(false));
                            *completion_state.borrow_mut() = Some(secondary_cancel.clone());
                            let worker_cancel = secondary_cancel.clone();
                            match secondary_pool
                                .spawn(move || load_secondary_live_desktop_data(worker_cancel))
                            {
                                Ok(secondary_job) => {
                                    let secondary_data = data_result.clone();
                                    let secondary_state = completion_state.clone();
                                    let secondary_generation = secondary_cancel.clone();
                                    secondary_tasks.spawn(async move {
                                        let outcome = secondary_job.await;
                                        let is_current = secondary_state
                                            .borrow()
                                            .as_ref()
                                            .is_some_and(|active| {
                                                Arc::ptr_eq(active, &secondary_generation)
                                            });
                                        if !is_current {
                                            return;
                                        }
                                        secondary_state.borrow_mut().take();
                                        if secondary_generation.load(Ordering::Acquire) {
                                            return;
                                        }
                                        if let Ok(Some(secondary)) = outcome {
                                            let next = secondary_data.with_untracked(|data| {
                                                let revision = data.revision.wrapping_add(1);
                                                data.with_secondary(secondary, revision)
                                            });
                                            secondary_data.set(next);
                                        }
                                    });
                                }
                                Err(_) => {
                                    completion_state.borrow_mut().take();
                                }
                            }
                        }
                    }

                    Ok(DesktopLoadOutcome::Cancelled) => {
                        let language = fixture::live(wcleaner_core::settings::load_settings).language;
                        status_result.set(combine_status(wcleaner_core::resources::tr(
                            &language,
                            "status.inventory-cancelled",
                        )));
                    }

                    Err(error) => {
                        let language = fixture::live(wcleaner_core::settings::load_settings).language;
                        status_result.set(combine_status(wcleaner_core::resources::trf(
                            &language,
                            "status.inventory-failed",
                            &[&error.to_string()],
                        )));
                    }
                }
            });
        }

        Err(error) => {
            cancel_state.borrow_mut().take();

            inventory_status.set(combine_operation_refresh_status(
                operation_status.as_deref(),
                wcleaner_core::resources::trf(
                    &language,
                    "status.inventory-queue-error",
                    &[&error.to_string()],
                ),
            ));

            scan_running.set(false);
        }
    }
}

/// Shared handle bundle for executing approved operations off the UI thread
/// and refreshing inventory data afterwards. Everything inside is cheap to
/// clone into button handlers.
#[derive(Clone)]
struct DesktopExec {
    #[cfg(windows)]
    program_icons: Option<programs::ProgramIcons>,
    dialogs: zgx_desktop::FileDialogs,
    export_visible_columns: Signal<bool>,
    focused_program: Signal<Option<String>>,
    review: leftovers::ReviewUi,
    cleanup: precision_cleanup::CleanupUi,
    bulk: programs::bulk::BulkUi,
    pool: BackgroundPool,
    tasks: TaskSpawner,
    data: Signal<DesktopData>,
    inventory_view: Signal<wcleaner_core::inventory_view::InventoryViewState>,
    status: Signal<String>,
    running: Signal<bool>,
    unsigned_uninstall: Signal<Option<programs::UnsignedUninstall>>,
    cancel_state: Rc<RefCell<Option<Arc<AtomicBool>>>>,
}

/// Shared settings-surface services. `revision` is bumped after every
/// validated write so the reactive settings view rebuilds even when the
/// visible status text happens to be identical to the previous one.
#[derive(Clone)]
struct SettingsUiState {
    runtime: zgx::reactive::Runtime,
    accent: Signal<wcleaner_core::settings::AccentColor>,
    surface: Signal<precision::Pattern>,
    reduce_motion: Signal<bool>,
    dialogs: zgx_desktop::FileDialogs,
    tasks: TaskSpawner,
    revision: Signal<u64>,
    scroll: Signal<f32>,
    cached_settings: Rc<RefCell<Option<(u64, wcleaner_core::settings::UiSettings)>>>,
}

impl SettingsUiState {
    /// Reuse the validated settings snapshot across renders until a save
    /// bumps `revision`, instead of re-reading settings.json on every view.
    fn current_settings(&self) -> wcleaner_core::settings::UiSettings {
        let revision = self.revision.with_untracked(|revision| *revision);
        if let Some((cached_revision, settings)) = self.cached_settings.borrow().as_ref()
            && *cached_revision == revision
        {
            return settings.clone();
        }
        let settings = wcleaner_core::settings::load_settings();
        *self.cached_settings.borrow_mut() = Some((revision, settings.clone()));
        settings
    }
}

#[derive(Clone)]
struct TraceUi {
    dialogs: zgx_desktop::FileDialogs,
    tasks: TaskSpawner,
    rename_input: Signal<String>,
    monitor_path: Signal<String>,
    monitor_artifact: Arc<std::sync::Mutex<Option<std::path::PathBuf>>>,
    monitor_revision: Signal<u64>,
    detail_state: Arc<std::sync::Mutex<TraceDetailState>>,
    detail_revision: Signal<u64>,
    detail_scroll: Signal<f32>,
    list_scroll: Signal<f32>,
    armed_delete: Signal<Option<String>>,
}

#[derive(Default)]
struct TraceDetailState {
    log_id: Option<String>,
    generation: u64,
    loading: bool,
    lines: Vec<String>,
    error: Option<String>,
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
enum TraceExportKind {
    Json,
    Zip,
    Text,
    Html,
}

impl TraceExportKind {
    fn label_key(self) -> &'static str {
        match self {
            Self::Json => "trace.export-json",
            Self::Zip => "trace.export-zip",
            Self::Text => "trace.export-text",
            Self::Html => "trace.export-html",
        }
    }

    fn suggested_file_name(self, log_id: &str) -> String {
        match self {
            Self::Json => format!("{log_id}.wctrace.json"),
            Self::Zip => format!("{log_id}.wctrace.zip"),
            Self::Text => format!("{log_id}.txt"),
            Self::Html => format!("{log_id}.html"),
        }
    }
}

fn desktop_history_database() -> std::path::PathBuf {
    if let Some(base) = std::env::var_os("LOCALAPPDATA") {
        std::path::PathBuf::from(base)
            .join("WCleaner")
            .join("history.db")
    } else {
        std::path::PathBuf::from("wcleaner-history.db")
    }
}

/// Queue a startup-entry state change on the background pool and refresh the
/// inventory afterwards. Mirrors the scan pipeline: the UI thread never blocks
/// on privileged execution, and completion only applies when it is current.
fn spawn_autoruns_operation<F>(exec: &DesktopExec, in_progress: String, operation: F)
where
    F: FnOnce() -> Result<String, String> + Send + 'static,
{
    spawn_desktop_operation(exec, in_progress, operation, |_| {});
}

fn spawn_desktop_operation(
    exec: &DesktopExec,
    in_progress: String,
    operation: impl FnOnce() -> Result<String, String> + Send + 'static,
    on_success: impl FnOnce(&DesktopExec) + 'static,
) {
    spawn_desktop_report(
        exec,
        in_progress,
        move || operation().map(|message| (message, ())),
        move |exec, ()| on_success(exec),
    );
}

// Deliver typed receipts through the same generation-checked task as the
// status line. UI code never infers a completed operation from status text.
fn spawn_desktop_report<R: Send + 'static>(
    exec: &DesktopExec,
    in_progress: String,
    operation: impl FnOnce() -> Result<(String, R), String> + Send + 'static,
    on_success: impl FnOnce(&DesktopExec, R) + 'static,
) {
    if exec.running.with_untracked(|running| *running) {
        let language = wcleaner_core::settings::load_settings().language;
        exec.status.set(wcleaner_core::resources::tr(
            &language,
            "status.another-op-running",
        ));
        return;
    }
    exec.running.set(true);
    exec.status.set(in_progress);
    if let Some(previous) = exec.cancel_state.borrow_mut().take() {
        previous.store(true, Ordering::Release);
    }
    let generation = Arc::new(AtomicBool::new(false));
    *exec.cancel_state.borrow_mut() = Some(generation.clone());
    match exec.pool.spawn(operation) {
        Ok(job) => {
            let tasks = exec.tasks.clone();
            let exec = exec.clone();
            let completion_generation = generation.clone();
            tasks.spawn(async move {
                let outcome = job.await;
                let is_current = exec
                    .cancel_state
                    .borrow()
                    .as_ref()
                    .is_some_and(|active| Arc::ptr_eq(active, &completion_generation));
                if !is_current {
                    return;
                }
                if completion_generation.load(Ordering::Acquire) {
                    // A cancelled observation must not display a late success
                    // effect. Still show the actual journal-derived status:
                    // a file operation already writing its backup may finish.
                    exec.cleanup.clear_receipt();
                }
                exec.cancel_state.borrow_mut().take();
                let operation_completion_status = match outcome {
                    Ok(Ok((message, report))) => {
                        exec.status.set(message.clone());
                        on_success(&exec, report);
                        message
                    }
                    Ok(Err(error)) => {
                        exec.status.set(error.clone());
                        error
                    }
                    Err(error) => {
                        let language = wcleaner_core::settings::load_settings().language;
                        let error_text = error.to_string();
                        let message = wcleaner_core::resources::trf(
                            &language,
                            "status.autoruns-op-failed",
                            &[&error_text],
                        );
                        exec.status.set(message.clone());
                        message
                    }
                };
                exec.running.set(false);
                start_desktop_inventory_load_with_operation_status(
                    &exec.pool,
                    &exec.tasks,
                    exec.data.clone(),
                    exec.status.clone(),
                    exec.running.clone(),
                    exec.inventory_view.clone(),
                    exec.cancel_state.clone(),
                    Some(operation_completion_status),
                );
            });
        }
        Err(error) => {
            exec.cancel_state.borrow_mut().take();
            exec.running.set(false);
            let language = wcleaner_core::settings::load_settings().language;
            exec.status.set(wcleaner_core::resources::trf(
                &language,
                "status.autoruns-queue-error",
                &[&error.to_string()],
            ));
        }
    }
}

/// Execute a reversible startup-entry state change through the exact shared
/// planning, approval, elevated-worker, and journaling pipeline the CLI uses.
/// Runs synchronously; callers must keep it off the UI thread. The operation
/// targets one precisely identified entry and the approval fingerprint binds
/// the exact target identity, so a changed entry is never mutated.
fn execute_startup_state_toggle(
    entry: &wcleaner_windows::StartupEntry,
    enable: bool,
) -> Result<String, String> {
    let registry_view = entry.registry_view.clone().ok_or_else(|| {
        "only registry Run/RunOnce startup entries support reversible state changes".to_string()
    })?;
    let target = wcleaner_core::CleanupTarget::StartupEntry {
        startup_id: entry.id.clone(),
        name: entry.name.clone(),
        command: entry.command.clone(),
        source: entry.source.clone(),
        registry_view,
        enabled: enable,
    };
    let account_scope = if entry.source.to_ascii_uppercase().starts_with("HKLM\\") {
        AccountScope::Machine
    } else {
        AccountScope::CurrentUser
    };
    execute_single_autoruns_target(
        wcleaner_core::Module::Autoruns,
        target,
        account_scope,
        "desktop-startup-state",
        &entry.id,
        enable,
    )
    .map(|_| {
        format!(
            "startup entry {} and verified on this machine",
            if enable { "enabled" } else { "disabled" }
        )
    })
}

fn execute_service_start_type(
    service: &wcleaner_windows::ServiceEntry,
    desired_start_type: u32,
    label: &str,
) -> Result<String, String> {
    if wcleaner_windows::service_protection_reason(&service.name).is_some() {
        return Err("protected services are never mutated".to_string());
    }
    let target = wcleaner_core::CleanupTarget::ServiceStartType {
        service_name: service.name.clone(),
        desired_start_type,
    };
    execute_single_autoruns_target(
        wcleaner_core::Module::Autoruns,
        target,
        AccountScope::Machine,
        "desktop-service-start-type",
        &service.name,
        desired_start_type as u64 != 0,
    )
    .map(|_| {
        format!(
            "service {} start type set to {label} and verified",
            service.name
        )
    })
}

fn execute_scheduled_task_state(
    task: &wcleaner_windows::ScheduledTaskEntry,
    enable: bool,
) -> Result<String, String> {
    if wcleaner_windows::scheduled_task_protection_reason(&task.task_path, &task.task_name)
        .is_some()
    {
        return Err("protected scheduled tasks are never mutated".to_string());
    }
    let target = wcleaner_core::CleanupTarget::ScheduledTaskState {
        task_path: task.task_path.clone(),
        task_name: task.task_name.clone(),
        desired_enabled: enable,
    };
    execute_single_autoruns_target(
        wcleaner_core::Module::Autoruns,
        target,
        AccountScope::Machine,
        "desktop-task-state",
        &task.task_name,
        enable,
    )
    .map(|_| {
        format!(
            "scheduled task {} {} and verified",
            task.task_name,
            if enable { "enabled" } else { "disabled" }
        )
    })
}

/// Shared single-target execution through the journaled engine. Returns the
/// operation id on success.
fn execute_single_autoruns_target(
    module: wcleaner_core::Module,
    target: wcleaner_core::CleanupTarget,
    account_scope: AccountScope,
    operation_prefix: &str,
    identity: &str,
    polarity: bool,
) -> Result<String, String> {
    let user_sid = wcleaner_windows::current_user_sid()
        .ok_or_else(|| "current user SID unavailable".to_string())?;
    let now = std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .map_err(|error| error.to_string())?
        .as_secs();
    let plan = wcleaner_core::OperationPlan {
        id: format!(
            "{operation_prefix}-{}",
            wcleaner_core::stable_hex_digest(
                format!("{identity}|{now}|{user_sid}|{polarity}").as_bytes()
            )
        ),
        module,
        account_scope: account_scope.clone(),
        scan_intensity: Some(wcleaner_core::ScanIntensity::Safe),
        targets: vec![target],
        requested_by_sid: user_sid.clone(),
        created_epoch_seconds: now,
    };
    let approval = wcleaner_core::Approval {
        operation_id: plan.id.clone(),
        plan_fingerprint: plan.fingerprint(),
        account_scope,
        granted_by_sid: user_sid,
        expires_epoch_seconds: now + 300,
    };
    let mut executor =
        wcleaner_engine::ElevatedItemExecutor::connect_with_error(&plan, &approval, now)
            .map_err(|error| error.to_string())?;
    let mut store = wcleaner_storage::Store::open(desktop_history_database())
        .map_err(|error| error.to_string())?;
    let report = wcleaner_engine::execute_plan(
        &mut store,
        &plan,
        &approval,
        &mut executor,
        &mut || false,
        now,
    )
    .map_err(|error| error.to_string())?;
    if report.cancelled {
        return Err("operation was cancelled; the target was not mutated".to_string());
    }
    if report.failed_items > 0 {
        return Err(format!(
            "operation failed ({} failed item(s)); the target was not mutated or was partially restored",
            report.failed_items
        ));
    }
    Ok(plan.id)
}

fn journaled_item_error_detail(
    store: &wcleaner_storage::Store,
    operation_id: &str,
) -> Option<String> {
    let record = store.operation_history_record(operation_id).ok()??;
    let payload: serde_json::Value =
        serde_json::from_str(&record.items.first()?.payload_json).ok()?;
    let error = payload.get("error")?;
    let text = error
        .as_str()
        .map(str::to_owned)
        .unwrap_or_else(|| error.to_string());
    const WORKER_PREFIX: &str = "elevated worker failed approved item: ";
    if let Some(response_text) = text.strip_prefix(WORKER_PREFIX)
        && let Ok(response) = serde_json::from_str::<serde_json::Value>(response_text)
        && let Some(detail) = response.get("detail").and_then(serde_json::Value::as_str)
    {
        return Some(detail.to_string());
    }
    Some(text)
}

/// Vendor-only uninstall execution for one precisely identified install entry.
/// Journaled, approval-stamped process termination through the elevated
/// worker: the same contract the CLI close paths use. Identity verification
/// (executable path plus exact creation filetime) is re-checked inside the
/// worker against a single handle, so a recycled pid can never be terminated,
/// and the operation is recorded in the operation journal.
pub(crate) fn execute_journaled_process_termination(
    process_id: u32,
    executable_path: &str,
    creation_filetime: u64,
) -> Result<String, String> {
    let user_sid = wcleaner_windows::current_user_sid()
        .ok_or_else(|| "current user SID unavailable".to_string())?;
    let now = std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .map_err(|error| error.to_string())?
        .as_secs();
    let plan = wcleaner_core::OperationPlan {
        id: format!(
            "desktop-process-termination-{}",
            wcleaner_core::stable_hex_digest(format!("{process_id}|{now}|{user_sid}").as_bytes())
        ),
        module: wcleaner_core::Module::HunterMode,
        account_scope: wcleaner_core::AccountScope::CurrentUser,
        scan_intensity: Some(wcleaner_core::ScanIntensity::Safe),
        targets: vec![wcleaner_core::CleanupTarget::ProcessTermination {
            process_id,
            executable_path: executable_path.to_string(),
            creation_filetime,
        }],
        requested_by_sid: user_sid.clone(),
        created_epoch_seconds: now,
    };
    let approval = wcleaner_core::Approval {
        operation_id: plan.id.clone(),
        plan_fingerprint: plan.fingerprint(),
        account_scope: plan.account_scope.clone(),
        granted_by_sid: user_sid,
        expires_epoch_seconds: now + 300,
    };
    let mut executor =
        wcleaner_engine::ElevatedItemExecutor::connect_with_error(&plan, &approval, now)
            .map_err(|error| error.to_string())?;
    let mut store = wcleaner_storage::Store::open(desktop_history_database())
        .map_err(|error| error.to_string())?;
    let execution = wcleaner_engine::execute_plan(
        &mut store,
        &plan,
        &approval,
        &mut executor,
        &mut || false,
        now,
    )
    .map_err(|error| error.to_string())?;
    if execution.failed_items > 0 {
        let detail = journaled_item_error_detail(&store, &plan.id)
            .unwrap_or_else(|| "worker did not provide failure detail".to_string());
        return Err(format!("process termination failed: {detail}"));
    }
    Ok(format!("process {process_id} termination journaled"))
}

/// Journaled, approval-stamped forced removal for a resolved install:
/// scans the install's file and registry roots read-only, selects the
/// automatic cleanup candidates exactly as the CLI forced-scan workflow
/// does, and executes them through the same shared engine path with a
/// typed plan recorded in the operation journal. Never a shell-out.
/// The second value says why files were left out when the scan was incomplete.
pub(crate) fn forced_scan_targets(
    entry: &InstallEntry,
    cancel: Option<std::sync::Arc<std::sync::atomic::AtomicBool>>,
) -> (Vec<wcleaner_core::CleanupTarget>, Option<String>) {
    let file_roots = wcleaner_windows::file_scan_roots_for_install(entry);
    let registry_roots = wcleaner_windows::registry_scan_roots_for_install(entry);
    let intensity = wcleaner_core::ScanIntensity::Safe;
    let file_report = wcleaner_scanner::scan_file_roots(&wcleaner_scanner::FileScanOptions {
        roots: file_roots,
        intensity: intensity.clone(),
        custom_exclusions: Vec::new(),
        max_depth: 64,
        max_entries: 200_000,
        cancel_after_entries: None,
        cancel_requested: cancel.clone(),
    });
    let registry_report = if registry_roots.is_empty() {
        wcleaner_scanner::RegistryScanReport::default()
    } else {
        wcleaner_scanner::scan_registry_roots(
            &wcleaner_windows::WindowsRegistryProvider,
            &wcleaner_scanner::RegistryScanOptions {
                roots: registry_roots,
                intensity: intensity.clone(),
                custom_exclusions: Vec::new(),
                max_depth: 64,
                max_entries: 200_000,
                cancel_after_entries: None,
                cancel_requested: cancel,
            },
        )
    };
    (
        wcleaner_scanner::automatic_cleanup_targets(&file_report, &registry_report),
        wcleaner_scanner::file_cleanup_withheld_reason(&file_report),
    )
}

/// Open one read-only history snapshot for a background poll task.
pub(crate) fn open_history_read_only() -> Result<wcleaner_storage::ReadOnlyStore, String> {
    wcleaner_storage::ReadOnlyStore::open_existing(desktop_history_database())
        .map_err(|error| error.to_string())
}

/// Progress of one exact operation: terminal rows versus total, keyed by the
/// operation id the executing thread published. Never inferred from recency.
pub(crate) fn forced_removal_progress_with_store(
    store: &wcleaner_storage::ReadOnlyStore,
    operation_id: &str,
) -> Option<(usize, usize)> {
    store.operation_progress(operation_id).ok().flatten()
}

/// Confirmed execution of a previously reviewed forced-removal target set:
/// rescans and refuses unless the target set fingerprint still matches the
/// reviewed one exactly — remnants changed after review can never execute
/// under the original confirmation.
pub(crate) fn execute_journaled_forced_removal(
    entry: &InstallEntry,
    reviewed_fingerprint: &str,
    cancel: Option<std::sync::Arc<std::sync::atomic::AtomicBool>>,
    operation_id_slot: Option<std::sync::Arc<std::sync::Mutex<Option<String>>>>,
) -> Result<String, String> {
    let (targets, files_withheld) = forced_scan_targets(entry, None);
    let actual_fingerprint = wcleaner_core::cleanup_target_set_fingerprint(&targets);
    if actual_fingerprint != reviewed_fingerprint {
        return Err(format!(
            "target set changed since review; rescan before confirming (reviewed {reviewed_fingerprint}, current {actual_fingerprint})"
        ));
    }
    if targets.is_empty() {
        return Err(files_withheld
            .unwrap_or_else(|| "no automatic cleanup candidates — nothing safe to remove".into()));
    }
    let user_sid = wcleaner_windows::current_user_sid()
        .ok_or_else(|| "current user SID unavailable".to_string())?;
    let now = std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .map_err(|error| error.to_string())?
        .as_secs();
    let target_count = targets.len();
    let plan = wcleaner_core::OperationPlan {
        id: format!(
            "picker-forced-removal-{}",
            wcleaner_core::stable_hex_digest(
                format!("{}|{now}|{user_sid}", entry.stable_id).as_bytes()
            )
        ),
        module: wcleaner_core::Module::ForcedRemoval,
        account_scope: entry.account_scope.clone(),
        scan_intensity: Some(wcleaner_core::ScanIntensity::Safe),
        targets,
        requested_by_sid: user_sid.clone(),
        created_epoch_seconds: now,
    };
    if let Some(slot) = &operation_id_slot {
        *slot.lock().unwrap() = Some(plan.id.clone());
    }
    // The approval window scales with the target set through the shared
    // bounded helper: the worker revalidates expiry at execution time for
    // every item, and each item is a journaled worker roundtrip, so a large
    // remnant set legitimately outlives a fixed short window — validation
    // evidence: 317 items exceeded 300 seconds and the worker correctly
    // rejected the remainder as expired.
    let approval = wcleaner_core::Approval {
        operation_id: plan.id.clone(),
        plan_fingerprint: plan.fingerprint(),
        account_scope: plan.account_scope.clone(),
        granted_by_sid: user_sid,
        expires_epoch_seconds: wcleaner_core::approval_expiration_epoch_seconds(
            now,
            plan.targets.len(),
        ),
    };
    let mut executor =
        wcleaner_engine::ElevatedItemExecutor::connect_with_error(&plan, &approval, now)
            .map_err(|error| error.to_string())?;
    let mut store = wcleaner_storage::Store::open(desktop_history_database())
        .map_err(|error| error.to_string())?;
    let execution = wcleaner_engine::execute_plan(
        &mut store,
        &plan,
        &approval,
        &mut executor,
        &mut || {
            cancel
                .as_ref()
                .is_some_and(|flag| flag.load(std::sync::atomic::Ordering::Acquire))
        },
        now,
    )
    .map_err(|error| error.to_string())?;
    if execution.failed_items > 0 {
        return Err(format!(
            "forced removal incomplete: {} of {target_count} items failed; examine the operation journal",
            execution.failed_items
        ));
    }
    if execution.cancelled {
        return Err(format!(
            "forced removal cancelled between items: {} of {target_count} completed before the stop; the journal records exactly which",
            execution.completed_items
        ));
    }
    Ok(format!(
        "forced removal completed: {target_count} remnants removed for {}",
        entry.display_name
    ))
}

#[derive(Clone)]
enum VendorUninstallOutcome {
    Completed(String),
    /// Nothing was started: the uninstaller has no digital signature and the
    /// user has not yet approved this exact file.
    UnsignedNeedsApproval {
        sha256: String,
    },
}

fn execute_vendor_uninstall_entry(
    entry: &InstallEntry,
    approved_unsigned_sha256: Option<&str>,
) -> Result<VendorUninstallOutcome, String> {
    if entry.uninstall_command.is_none() && entry.quiet_uninstall_command.is_none() {
        return Err("entry has no uninstall command; use forced removal analysis instead".into());
    }
    let unsigned_sha256 = wcleaner_windows::resolve_vendor_uninstall_invocation(
        std::slice::from_ref(entry),
        &entry.stable_id,
    )
    .map_err(|error| error.to_string())?
    .unsigned_sha256()
    .map(str::to_owned);
    if let Some(sha256) = &unsigned_sha256
        && approved_unsigned_sha256 != Some(sha256.as_str())
    {
        return Ok(VendorUninstallOutcome::UnsignedNeedsApproval {
            sha256: sha256.clone(),
        });
    }
    let user_sid = wcleaner_windows::current_user_sid()
        .ok_or_else(|| "current user SID unavailable".to_string())?;
    let now = std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .map_err(|error| error.to_string())?
        .as_secs();
    let target = wcleaner_core::install_entry_target_allowing_unsigned(entry, unsigned_sha256);
    let plan = wcleaner_core::OperationPlan {
        id: format!(
            "desktop-vendor-uninstall-{}",
            wcleaner_core::stable_hex_digest(
                format!("{}|{now}|{user_sid}", entry.stable_id).as_bytes()
            )
        ),
        module: wcleaner_core::Module::DesktopUninstall,
        account_scope: entry.account_scope.clone(),
        scan_intensity: Some(wcleaner_core::ScanIntensity::Safe),
        targets: vec![target],
        requested_by_sid: user_sid.clone(),
        created_epoch_seconds: now,
    };
    let approval = wcleaner_core::Approval {
        operation_id: plan.id.clone(),
        plan_fingerprint: plan.fingerprint(),
        account_scope: plan.account_scope.clone(),
        granted_by_sid: user_sid,
        expires_epoch_seconds: now + 300,
    };
    let mut executor =
        wcleaner_engine::ElevatedItemExecutor::connect_with_error(&plan, &approval, now)
            .map_err(|error| error.to_string())?;
    let mut store = wcleaner_storage::Store::open(desktop_history_database())
        .map_err(|error| error.to_string())?;
    let execution = wcleaner_engine::execute_vendor_uninstall_with_restore_preflight(
        &mut store,
        &plan,
        &approval,
        &mut executor,
        &mut || false,
        now,
        wcleaner_engine::VendorUninstallExecutionOptions {
            mode: wcleaner_engine::VendorUninstallMode::Interactive,
            restore_point_fallback: restore_point_policy(
                wcleaner_core::settings::load_settings().restore_point_before_uninstall,
            ),
        },
    )
    .map_err(|error| vendor_engine_error(&error))?;
    vendor_report_message(&execution.vendor, &entry.display_name)
        .map(VendorUninstallOutcome::Completed)
}

/// Someone who asked for a restore point gets a verified one, or nothing starts.
pub(crate) fn restore_point_policy(wanted: bool) -> wcleaner_engine::RestorePointFallbackPolicy {
    if wanted {
        wcleaner_engine::RestorePointFallbackPolicy::RequireVerifiedNew
    } else {
        wcleaner_engine::RestorePointFallbackPolicy::NotRequested
    }
}

fn vendor_engine_error(error: &wcleaner_engine::EngineError) -> String {
    match error {
        wcleaner_engine::EngineError::RestorePointUnavailable(_) => format!(
            "{error} - turn on System Protection in Windows, or uninstall without a restore point"
        ),
        wcleaner_engine::EngineError::RestorePointBoundary(_) => format!(
            "{error} - fallback is not allowed because the privileged worker response was not trustworthy"
        ),
        other => other.to_string(),
    }
}

/// Only `Ok` may continue to a leftover scan. Files that the vendor scheduled
/// for removal at restart still exist until then, so a pending restart stops
/// here even though the uninstaller itself succeeded.
fn vendor_report_message(
    report: &wcleaner_engine::ExecutionReport,
    display_name: &str,
) -> Result<String, String> {
    if report.cancelled {
        return Err("uninstall was cancelled".into());
    }
    if report.failed_items > 0 {
        return Err(format!(
            "vendor uninstaller failed ({} failed item(s)); examine the operation journal",
            report.failed_items
        ));
    }
    if report.pending_restart {
        return Err(format!(
            "The uninstaller for {display_name} finished, but Windows must restart to complete it. Restart before scanning for leftovers."
        ));
    }
    Ok(format!("vendor uninstaller completed for {display_name}"))
}

#[test]
fn vendor_uninstall_pending_restart_never_continues_to_leftovers() {
    let report = wcleaner_engine::ExecutionReport {
        operation_id: "synthetic".into(),
        completed_items: 1,
        failed_items: 0,
        cancelled: false,
        pending_restart: false,
    };
    assert!(vendor_report_message(&report, "Example").is_ok());

    let restart = wcleaner_engine::ExecutionReport {
        pending_restart: true,
        ..report.clone()
    };
    let message = vendor_report_message(&restart, "Example").unwrap_err();
    assert!(message.contains("Example") && message.contains("restart"));

    let cancelled = wcleaner_engine::ExecutionReport {
        cancelled: true,
        ..report.clone()
    };
    assert!(vendor_report_message(&cancelled, "Example").is_err());
    let failed = wcleaner_engine::ExecutionReport {
        failed_items: 1,
        ..report
    };
    assert!(vendor_report_message(&failed, "Example").is_err());
}

fn completed_operation_detail(
    database: &std::path::Path,
    operation_id: &str,
    detail_key: &str,
) -> Result<Option<serde_json::Value>, String> {
    let store = wcleaner_storage::ReadOnlyStore::open_existing(database)
        .map_err(|error| format!("operation history unavailable: {error}"))?;
    let Some(record) = store
        .operation_history_record(operation_id)
        .map_err(|error| format!("operation history record unavailable: {error}"))?
    else {
        return Ok(None);
    };
    for item in record.items {
        if item.state != "completed" {
            continue;
        }
        let payload: serde_json::Value = serde_json::from_str(&item.payload_json)
            .map_err(|error| format!("operation history payload is malformed: {error}"))?;
        if let Some(detail) = payload
            .get("result")
            .and_then(|result| result.get(detail_key))
        {
            return Ok(Some(detail.clone()));
        }
    }
    Ok(None)
}

fn firefox_extension_completion_message(
    operation_id: &str,
    extension_id: &str,
    profile_id: &str,
) -> String {
    let detail = match completed_operation_detail(
        &desktop_history_database(),
        operation_id,
        "firefox_extension_removal",
    ) {
        Ok(Some(detail)) => detail,
        Ok(None) => {
            return format!(
                "extension {extension_id} execution finished, but no completion evidence was recorded; review operation {operation_id} before assuming removal"
            );
        }
        Err(error) => {
            return format!(
                "extension {extension_id} execution finished, but completion evidence is unavailable ({error}); review operation {operation_id} before assuming removal"
            );
        }
    };
    let completion = detail
        .get("completion")
        .and_then(serde_json::Value::as_str)
        .unwrap_or("unavailable");
    let mut message = match completion {
        "verified" => format!(
            "extension {extension_id} removal verified in Firefox profile {profile_id}; before/after state matched the approved result"
        ),
        "verified_with_residue" => format!(
            "extension {extension_id} metadata removal verified in Firefox profile {profile_id}, but separate residue review is required"
        ),
        "uncertain" => format!(
            "extension {extension_id} removal completion is uncertain in Firefox profile {profile_id}; do not treat it as verified"
        ),
        other => format!(
            "extension {extension_id} execution finished with unavailable completion state {other:?}; review operation {operation_id}"
        ),
    };
    let uncertainties = detail
        .get("completion_uncertainties")
        .and_then(serde_json::Value::as_array)
        .map(|items| {
            items
                .iter()
                .filter_map(serde_json::Value::as_str)
                .collect::<Vec<_>>()
        })
        .unwrap_or_default();
    if !uncertainties.is_empty() {
        message.push_str(&format!(" Uncertainties: {}.", uncertainties.join("; ")));
    }
    if detail
        .get("residue_review_required")
        .and_then(serde_json::Value::as_bool)
        == Some(true)
    {
        message.push_str(
            " Residue review is separate and required before calling the browser profile clean.",
        );
    }
    message.push_str(" Firefox Sync or enterprise policy can reinstall the extension.");
    message
}

/// Firefox extension removal through the shared journaled engine. Discovery
/// is repeated at execution time and the target binds the exact
/// extensions.json hash, so a changed profile is never mutated. Chromium is
/// refused by design: Secure Preferences is tamper-signed and direct editing
/// is unsafe.
fn execute_firefox_extension_removal(stable_id: &str) -> Result<String, String> {
    let roots = wcleaner_windows::browser_profile_roots_for_current_user();
    let report = wcleaner_windows::browser_inventory_for_roots(&roots);
    let matches = report
        .extensions
        .iter()
        .filter(|extension| extension.stable_id == stable_id)
        .collect::<Vec<_>>();
    if matches.len() != 1 {
        return Err("extension identity is no longer unique or present; refusing".into());
    }
    let extension = matches[0];
    if extension.browser != wcleaner_browser::BrowserKind::Firefox {
        return Err(
            "only Firefox extension removal is supported; Chromium Secure Preferences is tamper-signed, package-backed Edge uninstall is not implemented, and IE removal is unvalidated"
                .into(),
        );
    }
    if extension.managed_or_policy {
        return Err("extension is managed or policy-controlled; removal is refused".into());
    }
    let running =
        wcleaner_windows::try_browser_processes_running(&wcleaner_browser::BrowserKind::Firefox)
            .map_err(|error| {
                format!("firefox running-process state is unavailable; removal is refused: {error}")
            })?;
    if !running.is_empty() {
        return Err(format!(
            "firefox is running in {} process(es); close it before extension removal",
            running.len()
        ));
    }
    let root = roots
        .iter()
        .find(|root| {
            root.browser == wcleaner_browser::BrowserKind::Firefox
                && root.profile_id == extension.profile_id
        })
        .ok_or_else(|| "firefox profile root for the extension is unavailable".to_string())?;
    let extensions_json_path = root.root.join("extensions.json");
    let current_text = std::fs::read_to_string(&extensions_json_path)
        .map_err(|error| format!("extensions.json unreadable before approval: {error}"))?;
    wcleaner_browser::plan_firefox_extension_removal(&current_text, &extension.extension_id)
        .map_err(|error| error.to_string())?;
    let expected_hash = wcleaner_core::approval_fingerprint(current_text.as_bytes());
    let target = wcleaner_core::CleanupTarget::FirefoxExtensionRemoval {
        browser: "firefox".into(),
        profile_id: extension.profile_id.clone(),
        profile_root: root.root.display().to_string(),
        extension_id: extension.extension_id.clone(),
        expected_extensions_json_sha256: expected_hash,
    };
    let operation_id = execute_single_autoruns_target(
        wcleaner_core::Module::BrowserExtensions,
        target,
        AccountScope::CurrentUser,
        "desktop-extension-removal",
        &extension.stable_id,
        true,
    )?;
    Ok(firefox_extension_completion_message(
        &operation_id,
        &extension.extension_id,
        &extension.profile_id,
    ))
}

/// Store app removal through the shared journaled engine. Rediscovery at
/// execution time plus the identity hash binding mean a changed or vanished
/// package is never mutated; protected, framework, system, and resource
/// packages are refused before any mutation.
fn execute_store_app_removal(package_full_name: &str) -> Result<String, String> {
    let entries = wcleaner_windows::discover_store_apps()
        .map_err(|error| format!("store app inventory unavailable: {error}"))?;
    let matches = entries
        .iter()
        .filter(|entry| entry.package_full_name == package_full_name)
        .collect::<Vec<_>>();
    if matches.len() != 1 {
        return Err("package identity is no longer unique or present; refusing".into());
    }
    let entry = matches[0];
    wcleaner_windows::validate_store_app_removable_with_inventory(entry, &entries)?;
    let target = wcleaner_windows::store_app_cleanup_target(entry);
    execute_single_autoruns_target(
        wcleaner_core::Module::WindowsApps,
        target,
        AccountScope::CurrentUser,
        "desktop-store-app-removal",
        &entry.package_full_name,
        true,
    )
    .map(|_| format!("store app {} removal completed", entry.name))
}

/// Multi-target journaled execution shared by desktop cleanup operations.
/// Same planning, approval, elevated-worker, and recovery pipeline as every
/// other mutation; synchronous - callers keep it off the UI thread.
fn execute_desktop_targets(
    module: wcleaner_core::Module,
    targets: Vec<wcleaner_core::CleanupTarget>,
    account_scope: AccountScope,
    operation_prefix: &str,
    fingerprint_seed: &str,
) -> Result<String, String> {
    let (_, _, report) = run_desktop_targets(
        module,
        targets,
        account_scope,
        operation_prefix,
        fingerprint_seed,
    )?;
    if report.cancelled {
        return Err("operation was cancelled; targets were not mutated".to_string());
    }
    if report.failed_items > 0 {
        return Err(format!(
            "operation completed with {} failed item(s) of {} - unaffected items completed and are journaled for recovery",
            report.failed_items,
            report.completed_items + report.failed_items
        ));
    }
    Ok(format!(
        "{} item(s) cleaned and quarantined with journaled recovery",
        report.completed_items
    ))
}

fn run_desktop_targets(
    module: wcleaner_core::Module,
    targets: Vec<wcleaner_core::CleanupTarget>,
    account_scope: AccountScope,
    operation_prefix: &str,
    fingerprint_seed: &str,
) -> Result<
    (
        wcleaner_storage::Store,
        wcleaner_core::OperationPlan,
        wcleaner_engine::ExecutionReport,
    ),
    String,
> {
    if targets.is_empty() {
        return Err("no eligible targets; nothing was executed".to_string());
    }
    let user_sid = wcleaner_windows::current_user_sid()
        .ok_or_else(|| "current user SID unavailable".to_string())?;
    let now = std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .map_err(|error| error.to_string())?
        .as_secs();
    let plan = wcleaner_core::OperationPlan {
        id: format!(
            "{operation_prefix}-{}",
            wcleaner_core::stable_hex_digest(
                format!("{fingerprint_seed}|{now}|{user_sid}").as_bytes()
            )
        ),
        module,
        account_scope: account_scope.clone(),
        scan_intensity: Some(wcleaner_core::ScanIntensity::Safe),
        targets,
        requested_by_sid: user_sid.clone(),
        created_epoch_seconds: now,
    };
    let approval = wcleaner_core::Approval {
        operation_id: plan.id.clone(),
        plan_fingerprint: plan.fingerprint(),
        account_scope,
        granted_by_sid: user_sid,
        expires_epoch_seconds: now + 300,
    };
    let mut executor =
        wcleaner_engine::ElevatedItemExecutor::connect_with_error(&plan, &approval, now)
            .map_err(|error| error.to_string())?;
    let mut store = wcleaner_storage::Store::open(desktop_history_database())
        .map_err(|error| error.to_string())?;
    let report = wcleaner_engine::execute_plan(
        &mut store,
        &plan,
        &approval,
        &mut executor,
        &mut || false,
        now,
    )
    .map_err(|error| error.to_string())?;
    Ok((store, plan, report))
}

/// Only reviewed files from the automatic set may reach the existing worker.
/// Reconcile the journal off-thread: a completed item can already be absent.
fn execute_junk_cleanup(
    targets: Vec<wcleaner_core::CleanupTarget>,
    seed: String,
) -> Result<(String, precision_cleanup::Receipt), String> {
    let (store, plan, report) = run_desktop_targets(
        wcleaner_core::Module::JunkFiles,
        targets,
        AccountScope::CurrentUser,
        "desktop-junk-cleanup",
        &seed,
    )?;
    let unverified = "Cannot verify cleanup results. Check Operation History before retrying.";
    if report.operation_id != plan.id {
        return Err(unverified.into());
    }
    let records = store
        .all_operation_items(&plan.id)
        .map_err(|error| format!("Cannot verify cleanup. Check Operation History: {error}"))?;
    let mut receipt = precision_cleanup::Receipt::from_records(&plan.id, &plan.targets, &records)
        .ok_or(unverified)?;
    let totals = receipt.totals().ok_or(unverified)?;
    if totals.deleted.checked_add(totals.absent) != Some(report.completed_items)
        || totals.failed != report.failed_items
        || (totals.not_completed > 0
            && !report.cancelled
            && !report.pending_restart
            && report.failed_items == 0)
    {
        return Err(unverified.into());
    }
    receipt.interrupted = report.cancelled
        || report.pending_restart
        || records
            .iter()
            .any(|item| matches!(item.state.as_str(), "interrupted" | "pending_restart"));
    if totals.failed > 0 {
        receipt.warning = precision_cleanup::failure_detail(&plan.id, &records);
    }
    // Only the counts that say something.
    let absent = if totals.absent > 0 {
        format!("; {} already gone", totals.absent)
    } else {
        String::new()
    };
    let status = if totals.failed > 0 || totals.not_completed > 0 || receipt.interrupted {
        let detail = receipt
            .warning
            .as_deref()
            .unwrap_or("Check Operation History before retrying.");
        format!(
            "Cleanup incomplete. {} of {} deleted; {} failed{absent}. {detail}",
            totals.deleted,
            plan.targets.len(),
            totals.failed,
        )
    } else {
        format!("Cleanup recorded: {} deleted{absent}", totals.deleted)
    };
    // No proof of a deletion means no animated failure receipt. A
    // legitimate already-absent-only completion still has a static report.
    if totals.deleted == 0 && (totals.failed > 0 || totals.not_completed > 0 || receipt.interrupted)
    {
        return Err(status);
    }
    Ok((status, receipt))
}

/// Restore one backup row or its operation remainder through the shared
/// operation-scoped Backup Manager pipeline. Corrupt rows are refused; file
/// rollback restores only missing exact payload entries, and changed current
/// files/registry values become explicit conflicts rather than overwrite
/// targets. Runs unelevated like the CLI: machine-scope targets fail honestly
/// with an access error rather than silently partial-restoring.
fn execute_backup_restore(row: BackupRow) -> Result<String, String> {
    execute_backup_rollback(row, false)
}

fn execute_backup_operation_rollback(row: BackupRow) -> Result<String, String> {
    execute_backup_rollback(row, true)
}

fn execute_backup_rollback(row: BackupRow, operation_remainder: bool) -> Result<String, String> {
    if row.operation_id == "unknown" {
        return Err(format!(
            "backup {} has no verified operation binding; rollback refused",
            row.backup_id
        ));
    }
    let vault = row.vault.clone();
    wcleaner_backup::validate_backup_vault_path(&vault).map_err(|error| error.to_string())?;
    // Verify the backup payload on demand, immediately before the mutation.
    // Startup-time verification was dropped from the inventory load because it
    // hashed every backup in the vault synchronously; verification here is
    // fresher evidence and keeps large vaults from blocking startup.
    let verification = if row.kind == "registry" {
        wcleaner_backup::registry::verify_registry_backup(&vault, &row.backup_id)
            .map(|_| ())
            .map_err(|error| error.to_string())
    } else {
        wcleaner_backup::verify_backup(&vault, &row.backup_id)
            .map(|_| ())
            .map_err(|error| error.to_string())
    };
    if let Err(error) = verification {
        return Err(format!(
            "backup {} is not verified ({}); restore refused",
            row.backup_id, error
        ));
    }
    let database = desktop_history_database();
    if !database.is_file() {
        return Err(format!(
            "operation history database is missing: {}; rollback refused",
            database.display()
        ));
    }
    let mut store = wcleaner_storage::Store::open(&database).map_err(|error| error.to_string())?;
    let selected = (!operation_remainder).then(|| vec![row.backup_id.clone()]);
    let mut registry_io = wcleaner_windows::WindowsRegistryBackupIo::default();
    let now = std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .map_err(|error| error.to_string())?
        .as_secs();
    let report = wcleaner_backup::manager::execute_operation_rollback(
        &mut store,
        &vault,
        &row.operation_id,
        selected.as_deref(),
        Some(&wcleaner_windows::WindowsSecurityMetadataIo),
        &mut registry_io,
        now,
    )
    .map_err(|error| error.to_string())?;
    let conflict_count = report.conflicted.len();
    let conflict_detail = report
        .conflicted
        .first()
        .map(|conflict| conflict.conflicts.join("; "))
        .unwrap_or_default();
    let mut message = format!(
        "rollback for operation {}: {} restored, {} already present, {} conflicted, {} unavailable, {} remaining",
        report.operation_id,
        report.restored_backup_ids.len(),
        report.already_restored_backup_ids.len(),
        conflict_count,
        report.skipped_unavailable_backup_ids.len(),
        report.remaining_backup_ids.len()
    );
    if !conflict_detail.is_empty() {
        message.push_str(&format!("; first conflict: {conflict_detail}"));
    }
    if !report.vendor_changes.is_empty() || !report.other_non_reversible_changes.is_empty() {
        message.push_str(
            "; vendor uninstall/package and other non-reversible changes were not rolled back",
        );
    }
    if !report.errors.is_empty() {
        return Err(format!(
            "{message}; stopped after {} backup error(s): {}",
            report.errors.len(),
            report.errors[0].error
        ));
    }
    Ok(message)
}

fn desktop_trace_library_root() -> std::path::PathBuf {
    std::env::var_os("LOCALAPPDATA")
        .map(std::path::PathBuf::from)
        .unwrap_or_else(|| std::path::PathBuf::from("."))
        .join("WCleaner")
        .join("TraceLibrary")
}

fn execute_trace_import(path: std::path::PathBuf) -> Result<String, String> {
    let metadata = std::fs::metadata(&path)
        .map_err(|error| format!("trace archive is not readable: {error}"))?;
    if metadata.len() > wcleaner_trace_library::MAX_TRACE_ARCHIVE_BYTES {
        return Err(format!(
            "trace archive exceeds the {} byte schema limit",
            wcleaner_trace_library::MAX_TRACE_ARCHIVE_BYTES
        ));
    }
    let file = std::fs::File::open(&path)
        .map_err(|error| format!("trace archive is not readable: {error}"))?;
    let mut bytes = Vec::new();
    file.take(wcleaner_trace_library::MAX_TRACE_ARCHIVE_BYTES + 1)
        .read_to_end(&mut bytes)
        .map_err(|error| format!("trace archive is not readable: {error}"))?;
    if bytes.len() as u64 > wcleaner_trace_library::MAX_TRACE_ARCHIVE_BYTES {
        return Err(format!(
            "trace archive exceeds the {} byte schema limit",
            wcleaner_trace_library::MAX_TRACE_ARCHIVE_BYTES
        ));
    }
    let library = wcleaner_trace_library::TraceLibrary::new(desktop_trace_library_root());
    let is_zip = path
        .extension()
        .and_then(|extension| extension.to_str())
        .is_some_and(|extension| extension.eq_ignore_ascii_case("zip"));
    let summary = if is_zip {
        library.import_zip_archive(&bytes)
    } else {
        library.import_archive(&bytes)
    }
    .map_err(|error| format!("trace archive rejected: {error}"))?;
    Ok(format!(
        "imported trace log `{}` ({} records; archive treated as data only)",
        summary.log_id, summary.record_count
    ))
}

fn installed_trace_archive_path(log_id: &str) -> std::path::PathBuf {
    desktop_trace_library_root().join(format!(
        "{log_id}.{}",
        wcleaner_trace_library::TRACE_LOG_EXTENSION
    ))
}

fn trace_output_path_identity(path: &std::path::Path) -> String {
    let candidate =
        path.canonicalize()
            .unwrap_or_else(|_| match (path.parent(), path.file_name()) {
                (Some(parent), Some(file_name)) => {
                    let parent = if parent.as_os_str().is_empty() {
                        std::path::Path::new(".")
                    } else {
                        parent
                    };
                    parent
                        .canonicalize()
                        .map(|parent| parent.join(file_name))
                        .unwrap_or_else(|_| path.to_path_buf())
                }
                _ => path.to_path_buf(),
            });
    let text = candidate.display().to_string().replace('/', "\\");
    let without_verbatim = text
        .strip_prefix(r"\\?\")
        .or_else(|| text.strip_prefix(r"\??\"))
        .unwrap_or(&text);
    let normalized = if let Some(unc) = without_verbatim.strip_prefix(r"UNC\") {
        format!(r"\\{unc}")
    } else {
        without_verbatim.to_string()
    };
    normalized.trim_end_matches('\\').to_ascii_lowercase()
}

fn execute_trace_export(
    log_id: String,
    output: std::path::PathBuf,
    kind: TraceExportKind,
) -> Result<String, String> {
    let library_path = installed_trace_archive_path(&log_id);
    if trace_output_path_identity(&output) == trace_output_path_identity(&library_path) {
        return Err(
            "refusing to overwrite the installed trace archive; choose a separate export path"
                .to_string(),
        );
    }
    let library = wcleaner_trace_library::TraceLibrary::new(desktop_trace_library_root());
    let bytes = match kind {
        TraceExportKind::Json => library.export_archive(&log_id),
        TraceExportKind::Zip => library.export_zip_archive(&log_id),
        TraceExportKind::Text => library.export_text(&log_id).map(String::into_bytes),
        TraceExportKind::Html => library.export_html(&log_id).map(String::into_bytes),
    }
    .map_err(|error| format!("trace export failed: {error}"))?;
    std::fs::write(&output, &bytes)
        .map_err(|error| format!("trace export target is not writable: {error}"))?;
    Ok(format!(
        "exported trace log `{log_id}` to {} ({} bytes)",
        output.display(),
        bytes.len()
    ))
}

fn execute_trace_rename(log_id: String, new_name: String) -> Result<String, String> {
    if new_name.trim().is_empty() {
        return Err("trace log name cannot be empty".to_string());
    }
    let library = wcleaner_trace_library::TraceLibrary::new(desktop_trace_library_root());
    let summary = library
        .rename(&log_id, new_name.trim())
        .map_err(|error| format!("trace rename failed: {error}"))?;
    Ok(format!(
        "renamed trace log `{log_id}` to `{}`",
        summary.display_name
    ))
}

fn execute_trace_delete(log_id: String) -> Result<String, String> {
    let library = wcleaner_trace_library::TraceLibrary::new(desktop_trace_library_root());
    let removed = library
        .delete(&log_id)
        .map_err(|error| format!("trace delete failed: {error}"))?;
    if removed {
        Ok(format!(
            "deleted trace log `{log_id}` permanently; no recovery backup is created"
        ))
    } else {
        Err(format!("trace log `{log_id}` was not found"))
    }
}

fn execute_trace_set_icon(log_id: String, icon_path: std::path::PathBuf) -> Result<String, String> {
    let format = match icon_path
        .extension()
        .and_then(|extension| extension.to_str())
        .map(|extension| extension.to_ascii_lowercase())
        .as_deref()
    {
        Some("png") => wcleaner_trace_library::TraceIconFormat::Png,
        Some("ico") => wcleaner_trace_library::TraceIconFormat::Ico,
        _ => return Err("trace icons must be .png or .ico files".to_string()),
    };
    let file = std::fs::File::open(&icon_path)
        .map_err(|error| format!("trace icon is not readable: {error}"))?;
    let mut bytes = Vec::new();
    file.take((wcleaner_trace_library::MAX_TRACE_ICON_BYTES + 1) as u64)
        .read_to_end(&mut bytes)
        .map_err(|error| format!("trace icon is not readable: {error}"))?;
    if bytes.len() > wcleaner_trace_library::MAX_TRACE_ICON_BYTES {
        return Err(format!(
            "trace icon exceeds the {} byte schema limit",
            wcleaner_trace_library::MAX_TRACE_ICON_BYTES
        ));
    }
    let library = wcleaner_trace_library::TraceLibrary::new(desktop_trace_library_root());
    library
        .set_icon(&log_id, format, &bytes)
        .map_err(|error| format!("trace icon rejected: {error}"))?;
    Ok(format!("updated icon for trace log `{log_id}`"))
}

fn execute_trace_clear_icon(log_id: String) -> Result<String, String> {
    let library = wcleaner_trace_library::TraceLibrary::new(desktop_trace_library_root());
    library
        .clear_icon(&log_id)
        .map_err(|error| format!("trace icon clear failed: {error}"))?;
    Ok(format!("cleared icon for trace log `{log_id}`"))
}

fn load_trace_detail_lines(log_id: &str) -> Result<Vec<String>, String> {
    let library = wcleaner_trace_library::TraceLibrary::new(desktop_trace_library_root());
    let bytes = library
        .export_archive(log_id)
        .map_err(|error| format!("trace log unavailable: {error}"))?;
    let log = wcleaner_trace_library::decode_trace_log(&bytes)
        .map_err(|error| format!("trace log invalid: {error}"))?;
    let mut lines = vec![
        format!("Log id: {}", log.log_id),
        format!("Display name: {}", log.display_name),
        format!(
            "Product: {} · version: {} · architecture: {:?}",
            log.product_id.as_deref().unwrap_or("unknown"),
            log.version.as_deref().unwrap_or("unknown"),
            log.normalized_trace.architecture
        ),
        format!(
            "Records: {} ({} automatic, {} review, {} blocked)",
            log.normalized_trace.records.len(),
            log.normalized_trace.replay.automatic,
            log.normalized_trace.replay.requires_review,
            log.normalized_trace.replay.blocked
        ),
        "Records are evidence for review/planning only; importing or inspecting never executes them."
            .to_string(),
        String::new(),
    ];
    let maximum_detail_records = 80usize;
    for record in log
        .normalized_trace
        .records
        .iter()
        .take(maximum_detail_records)
    {
        lines.push(format!(
            "#{} {:?} {:?} · ownership {:?} · disposition {:?}{}",
            record.sequence,
            record.operation,
            record.target,
            record.ownership_confidence,
            record.disposition,
            if record.review_reasons.is_empty() {
                String::new()
            } else {
                format!(" · review {:?}", record.review_reasons)
            }
        ));
    }
    if log.normalized_trace.records.len() > maximum_detail_records {
        lines.push(format!(
            "… {} additional record(s) omitted from this preview; export text/HTML for the full data-only report.",
            log.normalized_trace.records.len() - maximum_detail_records
        ));
    }
    Ok(lines)
}

fn bundled_trace_cli_path() -> Result<std::path::PathBuf, String> {
    let executable = std::env::current_exe()
        .map_err(|error| format!("desktop executable path unavailable: {error}"))?;
    let Some(directory) = executable.parent() else {
        return Err("desktop executable has no installation directory".to_string());
    };
    for name in ["wcleaner-cli.exe", "wcleaner-cli"] {
        let candidate = directory.join(name);
        if candidate.is_file() {
            return Ok(candidate);
        }
    }
    Err(format!(
        "wcleaner-cli is not installed beside the desktop app in {}",
        directory.display()
    ))
}

fn trace_cli_command(program: &std::path::Path) -> std::process::Command {
    let mut command = std::process::Command::new(program);
    #[cfg(windows)]
    {
        use std::os::windows::process::CommandExt as _;
        const CREATE_NO_WINDOW: u32 = 0x08000000;
        command.creation_flags(CREATE_NO_WINDOW);
    }
    command
}

fn trace_cli_error_detail(stderr: &[u8], status: std::process::ExitStatus) -> String {
    let detail = serde_json::from_slice::<serde_json::Value>(stderr)
        .ok()
        .and_then(|payload| {
            payload
                .get("error")
                .and_then(|error| error.get("message"))
                .and_then(serde_json::Value::as_str)
                .map(str::to_string)
        })
        .filter(|message| !message.trim().is_empty())
        .unwrap_or_else(|| String::from_utf8_lossy(stderr).trim().to_string());
    if detail.is_empty() {
        format!("wcleaner-cli exited with {status}")
    } else {
        format!("wcleaner-cli exited with {status}: {detail}")
    }
}

fn run_trace_cli(arguments: &[std::ffi::OsString]) -> Result<Vec<u8>, String> {
    let program = bundled_trace_cli_path()?;
    let output = trace_cli_command(&program)
        .args(arguments)
        .stdin(std::process::Stdio::null())
        .output()
        .map_err(|error| format!("failed to start wcleaner-cli: {error}"))?;
    if output.status.success() {
        Ok(output.stdout)
    } else {
        Err(trace_cli_error_detail(&output.stderr, output.status))
    }
}

fn run_trace_cli_cancellable(
    arguments: &[std::ffi::OsString],
    cancellation: Option<(Arc<AtomicBool>, Vec<std::ffi::OsString>, std::path::PathBuf)>,
) -> Result<Vec<u8>, String> {
    let program = bundled_trace_cli_path()?;
    let child = trace_cli_command(&program)
        .args(arguments)
        .stdin(std::process::Stdio::null())
        .stdout(std::process::Stdio::piped())
        .stderr(std::process::Stdio::piped())
        .spawn()
        .map_err(|error| format!("failed to start wcleaner-cli: {error}"))?;
    let (completion_sender, completion_receiver) = std::sync::mpsc::channel();
    std::thread::spawn(move || {
        let _ = completion_sender.send(child.wait_with_output());
    });
    let mut cancellation_delivered = false;
    let mut last_cancel_attempt = None::<std::time::Instant>;
    loop {
        match completion_receiver.try_recv() {
            Ok(Ok(output)) => {
                if output.status.success() {
                    return Ok(output.stdout);
                }
                return Err(trace_cli_error_detail(&output.stderr, output.status));
            }
            Ok(Err(error)) => {
                return Err(format!("failed to read wcleaner-cli output: {error}"));
            }
            Err(std::sync::mpsc::TryRecvError::Empty) => {
                if let Some((token, cancel_arguments, control_path)) = &cancellation
                    && !cancellation_delivered
                    && token.load(Ordering::Acquire)
                {
                    if control_path.exists() {
                        cancellation_delivered = true;
                    } else if last_cancel_attempt
                        .is_none_or(|instant| instant.elapsed() >= Duration::from_millis(500))
                    {
                        last_cancel_attempt = Some(std::time::Instant::now());
                        if let Ok(output) = trace_cli_command(&program)
                            .args(cancel_arguments)
                            .stdin(std::process::Stdio::null())
                            .output()
                        {
                            cancellation_delivered =
                                output.status.success() || control_path.exists();
                        }
                    }
                }
                std::thread::sleep(Duration::from_millis(100));
            }
            Err(std::sync::mpsc::TryRecvError::Disconnected) => {
                return Err("wcleaner-cli output reader stopped unexpectedly".to_string());
            }
        }
    }
}

fn execute_trace_monitor(
    installer_input: String,
    artifact_root: std::path::PathBuf,
    cancel_requested: Option<Arc<AtomicBool>>,
) -> Result<String, String> {
    let installer_text = installer_input.trim().trim_matches('"');
    if installer_text.is_empty() {
        return Err("choose an installer before starting monitored capture".to_string());
    }
    let installer_path = std::path::PathBuf::from(installer_text);
    if !installer_path.is_file() {
        return Err(format!(
            "installer does not exist or is not a file: {}",
            installer_path.display()
        ));
    }
    std::fs::create_dir_all(&artifact_root)
        .map_err(|error| format!("capture artifact directory is not writable: {error}"))?;
    let arguments = vec![
        std::ffi::OsString::from("trace"),
        std::ffi::OsString::from("monitor-installer"),
        std::ffi::OsString::from("--artifact-root"),
        artifact_root.clone().into_os_string(),
        std::ffi::OsString::from("--installer"),
        installer_path.clone().into_os_string(),
    ];
    let cancel_arguments = vec![
        std::ffi::OsString::from("trace"),
        std::ffi::OsString::from("cancel-capture"),
        std::ffi::OsString::from("--artifact-root"),
        artifact_root.clone().into_os_string(),
    ];
    let cancellation_token = cancel_requested.clone();
    let cancellation = cancel_requested.map(|token| {
        (
            token,
            cancel_arguments,
            artifact_root.join(wcleaner_capture::CAPTURE_CONTROL_FILE_NAME),
        )
    });
    let stdout = run_trace_cli_cancellable(&arguments, cancellation).map_err(|error| {
        format!(
            "monitored capture did not complete successfully and is not reported as a successful trace. {error}; inspect the trace library before retrying; partial artifacts may remain at {}",
            artifact_root.display()
        )
    })?;
    if cancellation_token.is_some_and(|token| token.load(Ordering::Acquire)) {
        return Err(format!(
            "cancellation was requested for the monitored capture; it is not reported as successful even if capture completed before the request was observed. Inspect the trace library before retrying; partial artifacts may remain at {}",
            artifact_root.display()
        ));
    }
    let payload: serde_json::Value = serde_json::from_slice(&stdout)
        .map_err(|error| format!("wcleaner-cli returned malformed capture output: {error}"))?;
    let log_id = payload
        .get("installed_log_id")
        .and_then(serde_json::Value::as_str)
        .unwrap_or("unknown");
    let records = payload
        .get("record_count")
        .and_then(serde_json::Value::as_u64)
        .unwrap_or_default();
    let review = payload
        .get("review_records")
        .and_then(serde_json::Value::as_u64)
        .unwrap_or_default();
    let blocked = payload
        .get("blocked_records")
        .and_then(serde_json::Value::as_u64)
        .unwrap_or_default();
    Ok(format!(
        "monitored installation captured as `{log_id}` ({records} records; {review} review, {blocked} blocked); inspect and review before uninstall"
    ))
}

fn execute_trace_cancel(artifact_root: std::path::PathBuf) -> Result<String, String> {
    let arguments = vec![
        std::ffi::OsString::from("trace"),
        std::ffi::OsString::from("cancel-capture"),
        std::ffi::OsString::from("--artifact-root"),
        artifact_root.clone().into_os_string(),
    ];
    run_trace_cli(&arguments)?;
    Ok(format!(
        "cancellation requested for the monitored capture; artifacts at {} will not be reported as a successful trace",
        artifact_root.display()
    ))
}

fn new_trace_monitor_artifact_root() -> std::path::PathBuf {
    let nanos = std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .map(|duration| duration.as_nanos())
        .unwrap_or_default();
    std::env::temp_dir().join(format!("wc-monitor-{}-{nanos}", std::process::id()))
}

fn spawn_trace_library_operation(
    exec: &Rc<DesktopExec>,
    in_progress: String,
    operation: impl FnOnce() -> Result<String, String> + Send + 'static,
) {
    spawn_desktop_operation(exec, in_progress, operation, |_| {});
}

fn spawn_trace_import_dialog(exec: Rc<DesktopExec>, trace: TraceUi) {
    let dialogs = trace.dialogs.clone();
    trace.tasks.spawn(async move {
        match dialogs
            .open_file(
                zgx_desktop::FileDialogOptions::new("Import trace archive").filter(
                    zgx_desktop::FileFilter::new("WCleaner trace archives", ["json", "zip"]),
                ),
            )
            .await
        {
            Ok(Some(path)) => {
                spawn_trace_library_operation(
                    &exec,
                    format!("Importing trace archive {}...", path.display()),
                    move || execute_trace_import(path),
                );
            }
            Ok(None) => {}
            Err(error) => {
                exec.status
                    .set(format!("trace archive dialog unavailable: {error}"));
            }
        }
    });
}

fn spawn_trace_export_dialog(
    exec: Rc<DesktopExec>,
    trace: TraceUi,
    log_id: String,
    kind: TraceExportKind,
) {
    let dialogs = trace.dialogs.clone();
    let extension = match kind {
        TraceExportKind::Json => "json",
        TraceExportKind::Zip => "zip",
        TraceExportKind::Text => "txt",
        TraceExportKind::Html => "html",
    };
    let file_name = kind.suggested_file_name(&log_id);
    trace.tasks.spawn(async move {
        match dialogs
            .save_file(
                zgx_desktop::FileDialogOptions::new("Export trace log")
                    .file_name(file_name)
                    .filter(zgx_desktop::FileFilter::new(
                        "Selected export format",
                        [extension],
                    )),
            )
            .await
        {
            Ok(Some(path)) => {
                let progress = format!("Exporting trace log `{log_id}`...");
                spawn_trace_library_operation(&exec, progress, move || {
                    execute_trace_export(log_id, path, kind)
                });
            }
            Ok(None) => {}
            Err(error) => {
                exec.status
                    .set(format!("trace export dialog unavailable: {error}"));
            }
        }
    });
}

fn spawn_trace_icon_dialog(exec: Rc<DesktopExec>, trace: TraceUi, log_id: String) {
    let dialogs = trace.dialogs.clone();
    trace.tasks.spawn(async move {
        match dialogs
            .open_file(
                zgx_desktop::FileDialogOptions::new("Choose trace log icon").filter(
                    zgx_desktop::FileFilter::new("PNG or ICO images", ["png", "ico"]),
                ),
            )
            .await
        {
            Ok(Some(path)) => {
                let progress = format!("Updating icon for trace log `{log_id}`...");
                spawn_trace_library_operation(&exec, progress, move || {
                    execute_trace_set_icon(log_id, path)
                });
            }
            Ok(None) => {}
            Err(error) => {
                exec.status
                    .set(format!("trace icon dialog unavailable: {error}"));
            }
        }
    });
}

fn spawn_trace_installer_dialog(exec: Rc<DesktopExec>, trace: TraceUi) {
    let dialogs = trace.dialogs.clone();
    let monitor_path = trace.monitor_path.clone();
    trace.tasks.spawn(async move {
        match dialogs
            .open_file(
                zgx_desktop::FileDialogOptions::new("Choose installer to monitor").filter(
                    zgx_desktop::FileFilter::new("Executable installers", ["exe"]),
                ),
            )
            .await
        {
            Ok(Some(path)) => {
                monitor_path.set(path.display().to_string());
            }
            Ok(None) => {}
            Err(error) => {
                exec.status
                    .set(format!("installer dialog unavailable: {error}"));
            }
        }
    });
}

fn clear_trace_detail_if(trace: &TraceUi, log_id: &str) {
    let mut state = trace.detail_state.lock().unwrap();
    if state.log_id.as_deref() != Some(log_id) {
        return;
    }
    state.generation = state.generation.wrapping_add(1);
    state.log_id = None;
    state.loading = false;
    state.lines.clear();
    state.error = None;
    drop(state);
    trace.detail_revision.update(|revision| *revision += 1);
}

fn spawn_trace_detail_load(exec: &DesktopExec, trace: &TraceUi, log_id: String) {
    let generation = {
        let mut state = trace.detail_state.lock().unwrap();
        state.generation = state.generation.wrapping_add(1);
        state.log_id = Some(log_id.clone());
        state.loading = true;
        state.lines.clear();
        state.error = None;
        state.generation
    };
    trace.detail_scroll.set(0.);
    trace.detail_revision.update(|revision| *revision += 1);
    let worker_log_id = log_id.clone();
    match exec
        .pool
        .spawn(move || load_trace_detail_lines(&worker_log_id))
    {
        Ok(job) => {
            let trace = trace.clone();
            trace.tasks.spawn(async move {
                let outcome = job.await;
                let mut state = trace.detail_state.lock().unwrap();
                if state.generation != generation {
                    return;
                }
                state.loading = false;
                match outcome {
                    Ok(Ok(lines)) => {
                        state.lines = lines;
                        state.error = None;
                    }
                    Ok(Err(error)) => {
                        state.lines.clear();
                        state.error = Some(error);
                    }
                    Err(error) => {
                        state.lines.clear();
                        state.error = Some(format!("trace detail task failed: {error}"));
                    }
                }
                drop(state);
                trace.detail_revision.update(|revision| *revision += 1);
            });
        }
        Err(error) => {
            let mut state = trace.detail_state.lock().unwrap();
            state.loading = false;
            state.error = Some(format!("trace detail could not be queued: {error}"));
            drop(state);
            trace.detail_revision.update(|revision| *revision += 1);
        }
    }
}

fn spawn_trace_monitor_operation(exec: &Rc<DesktopExec>, trace: &TraceUi, installer: String) {
    if exec.running.with_untracked(|running| *running) {
        let language = wcleaner_core::settings::load_settings().language;
        exec.status.set(wcleaner_core::resources::tr(
            &language,
            "status.another-op-running",
        ));
        return;
    }
    if trace.monitor_artifact.lock().unwrap().is_some() {
        exec.status
            .set("a monitored installation capture is already running".to_string());
        return;
    }
    let artifact_root = new_trace_monitor_artifact_root();
    *trace.monitor_artifact.lock().unwrap() = Some(artifact_root.clone());
    trace.monitor_revision.update(|revision| *revision += 1);
    exec.running.set(true);
    exec.status.set(format!(
        "monitored installation capture running; artifacts are in {}",
        artifact_root.display()
    ));
    let generation = Arc::new(AtomicBool::new(false));
    *exec.cancel_state.borrow_mut() = Some(generation.clone());
    let worker_cancel = generation.clone();
    let worker_artifact = artifact_root.clone();
    let job = exec
        .pool
        .spawn(move || execute_trace_monitor(installer, worker_artifact, Some(worker_cancel)));
    match job {
        Ok(job) => {
            let exec = exec.clone();
            let trace = trace.clone();
            let completion_generation = generation.clone();
            let completion_artifact = artifact_root.clone();
            trace.tasks.spawn(async move {
                let outcome = job.await;
                {
                    let mut active = trace.monitor_artifact.lock().unwrap();
                    if active.as_ref() == Some(&completion_artifact) {
                        active.take();
                    }
                }
                trace.monitor_revision.update(|revision| *revision += 1);
                let is_current = exec
                    .cancel_state
                    .borrow()
                    .as_ref()
                    .is_some_and(|active| Arc::ptr_eq(active, &completion_generation));
                if !is_current {
                    return;
                }
                exec.cancel_state.borrow_mut().take();
                let operation_completion_status = match outcome {
                    Ok(Ok(message)) => {
                        exec.status.set(message.clone());
                        message
                    }
                    Ok(Err(error)) => {
                        exec.status.set(error.clone());
                        error
                    }
                    Err(error) => {
                        let message = format!("monitored capture task failed: {error}");
                        exec.status.set(message.clone());
                        message
                    }
                };
                exec.running.set(false);
                start_desktop_inventory_load_with_operation_status(
                    &exec.pool,
                    &exec.tasks,
                    exec.data.clone(),
                    exec.status.clone(),
                    exec.running.clone(),
                    exec.inventory_view.clone(),
                    exec.cancel_state.clone(),
                    Some(operation_completion_status),
                );
            });
        }
        Err(error) => {
            exec.cancel_state.borrow_mut().take();
            exec.running.set(false);
            {
                let mut active = trace.monitor_artifact.lock().unwrap();
                if active.as_ref() == Some(&artifact_root) {
                    active.take();
                }
            }
            trace.monitor_revision.update(|revision| *revision += 1);
            exec.status
                .set(format!("monitored capture could not be queued: {error}"));
        }
    }
}

fn spawn_trace_cancel_operation(
    exec: &Rc<DesktopExec>,
    trace: &TraceUi,
    artifact_root: std::path::PathBuf,
) {
    if let Some(token) = exec.cancel_state.borrow().as_ref() {
        token.store(true, Ordering::Release);
    }
    exec.status.set(format!(
        "requesting cancellation for monitored capture at {}...",
        artifact_root.display()
    ));
    match exec.pool.spawn(move || execute_trace_cancel(artifact_root)) {
        Ok(job) => {
            let exec = exec.clone();
            trace.tasks.spawn(async move {
                match job.await {
                    Ok(Ok(message)) => {
                        exec.status.set(message);
                    }
                    Ok(Err(error)) => {
                        exec.status.set(error);
                    }
                    Err(error) => {
                        exec.status
                            .set(format!("capture cancellation task failed: {error}"));
                    }
                }
            });
        }
        Err(error) => {
            exec.status
                .set(format!("capture cancellation could not be queued: {error}"));
        }
    }
}

/// Execute the traced uninstall for one library log through the exact shared
/// planning pipeline as the CLI: decode the validated archive, plan in
/// complete mode, refuse wholesale on blocked/unresolvable records, reconcile
/// against live state (post-install modifications and untraced directory
/// contents become review-only), then run the journaled engine. Deepest-first
/// ordering removes children before their parent directories.
fn execute_traced_uninstall_log(log_id: String) -> Result<String, String> {
    let root = desktop_trace_library_root();
    let library = wcleaner_trace_library::TraceLibrary::new(&root);
    let bytes = library
        .export_archive(&log_id)
        .map_err(|error| format!("trace log unavailable: {error}"))?;
    let log = wcleaner_trace_library::decode_trace_log(&bytes)
        .map_err(|error| format!("trace log invalid: {error}"))?;
    let plan = wcleaner_engine::traced::plan_traced_uninstall(&log, "complete", &[]);
    if !plan.unresolvable_records.is_empty() || !plan.blocked_records.is_empty() {
        return Err(format!(
            "trace log has {} blocked and {} unresolvable record(s); execution refused rather than guessing",
            plan.blocked_records.len(),
            plan.unresolvable_records.len()
        ));
    }
    let (mut targets, review_records) = wcleaner_engine::traced::reconcile_traced_targets(
        &plan.deletion_targets,
        &plan.automatic_records,
    );
    wcleaner_engine::traced::sort_traced_targets_deepest_first(&mut targets);
    let target_count = targets.len();
    let outcome = execute_desktop_targets(
        wcleaner_core::Module::TracedPrograms,
        targets,
        AccountScope::CurrentUser,
        "desktop-traced-uninstall",
        &log_id,
    )?;
    Ok(format!(
        "{outcome}; {} record(s) remain review-only (post-install modifications or untraced contents are never auto-deleted)",
        review_records.len() + plan.review_records.len()
    ))
    .map(|text| format!("{text} across {target_count} target(s)"))
}

/// Execute one browser privacy category cleanup through the shared planner
/// and journaled pipeline. Firefox history is row-level inside the worker
/// (bookmarks preserved); everything is backed up before mutation.
fn execute_browser_privacy_cleanup(
    browser: String,
    profile_id: String,
    category: String,
) -> Result<String, String> {
    let now = std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .map_err(|error| error.to_string())?
        .as_secs();
    let (plan, _preview) = wcleaner_engine::browser::plan_browser_category_cleanup(
        &browser,
        &profile_id,
        &category,
        "desktop-browser-clean",
        now,
    )?;
    let approval = wcleaner_core::Approval {
        operation_id: plan.id.clone(),
        plan_fingerprint: plan.fingerprint(),
        account_scope: plan.account_scope.clone(),
        granted_by_sid: plan.requested_by_sid.clone(),
        expires_epoch_seconds: now + 300,
    };
    let mut executor =
        wcleaner_engine::ElevatedItemExecutor::connect_with_error(&plan, &approval, now)
            .map_err(|error| error.to_string())?;
    let mut store = wcleaner_storage::Store::open(desktop_history_database())
        .map_err(|error| error.to_string())?;
    let report = wcleaner_engine::execute_plan(
        &mut store,
        &plan,
        &approval,
        &mut executor,
        &mut || false,
        now,
    )
    .map_err(|error| error.to_string())?;
    if report.failed_items > 0 {
        return Err("cleanup completed with failed item(s); see operation history".to_string());
    }
    Ok(format!(
        "{category} cleaned for {browser} profile {profile_id}; recoverable backup journaled"
    ))
}

/// Execute a hunter-targeted vendor uninstall: the window identity is
/// re-enumerated live at execution time and must still bind the clicked pid
/// to exactly one inventory entry; a closed, ambiguous, or retargeted window
/// refuses rather than guessing. Execution then reuses the exact vendor
/// uninstall pipeline as Programs rows.
fn execute_hunter_uninstall(
    pid: u32,
    creation_filetime: u64,
    expected_id: String,
    approved_unsigned_sha256: Option<&str>,
) -> Result<VendorUninstallOutcome, String> {
    let entries =
        wcleaner_windows::discover_desktop_installs().map_err(|error| error.to_string())?;
    let windows = wcleaner_windows::enumerate_hunter_window_identities(&entries);
    // Never resolve a recycled PID to a different process or application.
    // Passing None retains the resolver's exactly-one-match requirement.
    let (stable_id, matched) =
        wcleaner_engine::hunter::resolve_hunter_stable_id(&windows, pid, None)?;
    if expected_id.trim().is_empty()
        || creation_filetime == 0
        || stable_id != expected_id
        || matched
            .iter()
            .any(|window| window.ambiguous || window.creation_filetime != Some(creation_filetime))
    {
        return Err("Hunter target changed or cannot be verified. Refresh and try again.".into());
    }
    let matches = entries
        .iter()
        .filter(|entry| entry.stable_id == stable_id)
        .collect::<Vec<_>>();
    if matches.len() != 1 {
        return Err(format!(
            "stable install ID must resolve to exactly one entry, found {}",
            matches.len()
        ));
    }
    let entry = matches[0].clone();
    execute_vendor_uninstall_entry(&entry, approved_unsigned_sha256)
}

thread_local! {
    static FONT_SCALE: std::cell::Cell<f64> = const { std::cell::Cell::new(1.0) };
}

/// Scale a base font size by the validated UI settings factor. The factor is
/// set once on the UI thread at startup and never mutated afterwards, so view
/// closures can read it freely.
fn scaled_font(base: f64) -> f32 {
    FONT_SCALE.with(|scale| (base * scale.get()) as f32)
}

fn set_font_scale(factor: f64) {
    FONT_SCALE.with(|scale| scale.set(factor));
}

/// The OS light/dark application preference from the Windows personalization
/// key. Absent or unreadable values mean light, matching the shell default.
fn system_prefers_dark() -> bool {
    wcleaner_windows::system_prefers_dark_theme()
}

/// Resolve the configured theme against a live system light/dark preference
/// so OS theme changes retheme the shell without a restart when the user
/// follows the system.
fn resolve_live_theme(
    theme: wcleaner_core::settings::Theme,
    system_dark: bool,
    system_contrast: bool,
) -> wcleaner_core::settings::Theme {
    match theme {
        wcleaner_core::settings::Theme::System if system_contrast => {
            wcleaner_core::settings::Theme::HighContrast
        }
        wcleaner_core::settings::Theme::System => {
            if system_dark {
                wcleaner_core::settings::Theme::Dark
            } else {
                wcleaner_core::settings::Theme::Light
            }
        }
        other => other,
    }
}

const UI_SANS: &str = "Geist";
const UI_MONO: &str = "Geist Mono";
const BUNDLED_UI_FONTS: [&[u8]; 2] = [
    include_bytes!("precision/fonts/Geist.ttf"),
    include_bytes!("precision/fonts/GeistMono.ttf"),
];

fn desktop_application() -> Result<Application, Box<dyn std::error::Error>> {
    let mut desktop = Application::new();
    for bytes in BUNDLED_UI_FONTS {
        desktop = desktop.font(zgx_desktop::FontData::new(Arc::<[u8]>::from(bytes))?);
    }
    Ok(desktop)
}

const UI_FONT_FAMILIES: [wcleaner_core::settings::UiFontFamily; 6] = [
    wcleaner_core::settings::UiFontFamily::System,
    wcleaner_core::settings::UiFontFamily::Serif,
    wcleaner_core::settings::UiFontFamily::Monospace,
    wcleaner_core::settings::UiFontFamily::SegoeUi,
    wcleaner_core::settings::UiFontFamily::Georgia,
    wcleaner_core::settings::UiFontFamily::Consolas,
];

fn zgx_font_family(family: wcleaner_core::settings::UiFontFamily) -> zgx::text_layout::FontFamily {
    use wcleaner_core::settings::UiFontFamily;
    match family {
        UiFontFamily::System => FontFamily::from(UI_SANS),
        UiFontFamily::Serif => zgx::text_layout::FontFamily::Serif,
        UiFontFamily::Monospace => zgx::text_layout::FontFamily::Monospace,
        UiFontFamily::SegoeUi => zgx::text_layout::FontFamily::from("Segoe UI"),
        UiFontFamily::Georgia => zgx::text_layout::FontFamily::from("Georgia"),
        UiFontFamily::Consolas => zgx::text_layout::FontFamily::from("Consolas"),
    }
}

fn zgx_font_theme_name(
    theme: wcleaner_core::settings::Theme,
    family: wcleaner_core::settings::UiFontFamily,
    accent: wcleaner_core::settings::AccentColor,
) -> String {
    use wcleaner_core::settings::{AccentColor, Theme};
    let appearance = match theme {
        Theme::Dark => "dark",
        Theme::HighContrast => "contrast",
        Theme::Light | Theme::System => "light",
    };
    let accent = if theme == Theme::HighContrast {
        AccentColor::Orange
    } else {
        accent
    };
    format!(
        "wcleaner-{appearance}-{}-{}",
        family.as_str(),
        accent.as_str()
    )
}

fn register_font_themes(themes: &zgx::theme::Themes) {
    use wcleaner_core::settings::{AccentColor, Theme};
    use zgx::theme::{ThemeKind, tok};
    for family in UI_FONT_FAMILIES {
        for (appearance, base, kind) in [
            (Theme::Light, zgx::theme::LIGHT, ThemeKind::Light),
            (Theme::Dark, zgx::theme::DARK, ThemeKind::Dark),
            (Theme::HighContrast, zgx::theme::DARK, ThemeKind::Dark),
        ] {
            for accent in AccentColor::ALL {
                if appearance == Theme::HighContrast && accent != AccentColor::Orange {
                    continue;
                }
                let c = precision::palette(appearance, accent);
                let theme =
                    zgx::theme::Theme::new(zgx_font_theme_name(appearance, family, accent), kind)
                        .extending(base)
                        .with(tok::ACCENT, rgb(c.accent))
                        .with(tok::ACCENT_HOVER, rgb(c.accent_hover()))
                        .with(tok::ACCENT_TEXT, rgb(c.on_accent()))
                        .with(tok::FOCUS_RING, rgb(c.accent))
                        .with(tok::SELECTION_ITEM, rgb(c.active))
                        .with(tok::SURFACE_BASE, rgb(c.panel))
                        .with(tok::SURFACE_RAISED, rgb(c.elevated))
                        .with(tok::SURFACE_OVERLAY, rgb(c.elevated))
                        .with(tok::TEXT_PRIMARY, rgb(c.primary))
                        .with(tok::TEXT_SECONDARY, rgb(c.secondary))
                        .with(tok::TEXT_TERTIARY, rgb(c.muted))
                        .with(tok::BORDER, rgb(c.border))
                        .with(tok::BORDER_SUBTLE, rgb(c.border))
                        .with(tok::BORDER_STRONG, rgb(c.strong))
                        .with(tok::FONT_SANS, zgx_font_family(family))
                        .with(tok::FONT_MONO, FontFamily::from(UI_MONO));
                let theme = if c.contrast() {
                    theme
                        .with(tok::HOVER, rgba(0xffffff33))
                        .with(tok::PRESSED, rgba(0xffffff4d))
                } else {
                    let (hover, pressed, text) = if c.is_light() {
                        (0x00000012, 0x00000024, 0x00000033)
                    } else {
                        (0xffffff17, 0xffffff26, 0xffffff3d)
                    };
                    theme
                        .with(tok::HOVER, rgba(hover))
                        .with(tok::PRESSED, rgba(pressed))
                        .with(tok::SELECTION, rgba(text))
                        .with(tok::SCROLLBAR_THUMB, rgb(c.strong))
                        .with(tok::SCROLLBAR_THUMB_ACTIVE, rgb(c.muted))
                };
                themes.register(theme);
            }
        }
    }
}

fn desktop_module_from_id(id: &str) -> DesktopModule {
    match id {
        "home" => DesktopModule::Home,
        "hunter" => DesktopModule::Hunter,
        "autoruns" => DesktopModule::Autoruns,
        "windows-apps" => DesktopModule::WindowsApps,
        "browser-extensions" => DesktopModule::BrowserExtensions,
        "browser-cleaner" => DesktopModule::BrowserCleaner,
        "junk-files" => DesktopModule::JunkFiles,
        "backups" => DesktopModule::Backups,
        "trace-logs" => DesktopModule::TraceLogs,
        "windows-tools" => DesktopModule::Tools,
        "history" => DesktopModule::OperationHistory,
        // Not a valid persisted start module (the schema excludes it) but the
        // validation-hook override uses it to open the settings surface.
        "settings" => DesktopModule::Settings,
        _ => DesktopModule::Programs,
    }
}

#[cfg(windows)]
fn install_window_icons(cx: &mut zgx_desktop::WindowContext) {
    // Application::run builds the view *before* the native HWND exists.
    // Bind to native readiness, including window recreation, not a timer.
    let ready = cx.window_info.ready.clone();
    let effect = cx.ui.runtime.effect(move || {
        if ready.get() {
            wcleaner_windows::apply_window_icons();
        }
    });
    cx.on_closed(move || drop(effect));
}

fn main() -> Result<(), Box<dyn std::error::Error>> {
    fixture::initialize()?;
    // Renderer policy: zgx's auto selection falls back to the software
    // raster presenter whenever no hardware adapter exists, and the raster
    // presenter does not composite at all on the software-adapter display
    // stacks validated so far (the window stays transparent to what is
    // behind it), while the GPU path presents correctly even through the
    // CPU/Dx12 Microsoft Basic Render Driver. Prefer the GPU path unless
    // the operator overrides it; an explicit ZGX_RENDERER always wins.
    if std::env::var_os("ZGX_RENDERER").is_none() {
        unsafe { std::env::set_var("ZGX_RENDERER", "gpu") };
    }
    tracing_subscriber::fmt()
        .with_env_filter(tracing_subscriber::EnvFilter::from_default_env())
        .init();

    wcleaner_windows::ask_for_admin_once();

    if fixture::current().is_none() && std::env::args().any(|arg| arg == "--picker") {
        let picker_settings = wcleaner_core::settings::load_settings();
        let compact = picker_settings.picker_compact;
        desktop_application()?
            .window(WindowOptions {
                title: "WCleaner Picker".into(),
                width: if compact { 240. } else { 300. },
                height: if compact { 270. } else { 330. },
                decorations: true,
                level: zgx_desktop::WindowLevel::AlwaysOnTop,
                ..Default::default()
            })
            .run(move |cx| {
                #[cfg(windows)]
                install_window_icons(cx);
                // zgx has no general tray API. When the validated preference
                // is enabled, the narrow Windows adapter owns one
                // notification-area return icon for the lifetime of exactly
                // this picker window. Clicking it restores the picker; Escape
                // still closes without selecting a target. Startup failure is
                // logged as validation evidence but never disables the picker.
                if picker_settings.minimize_to_tray {
                    match wcleaner_windows::PickerTrayReturn::start() {
                        Ok(tray_return) => {
                            picker::append_picker_log(serde_json::json!({
                                "action": "tray_return_ready",
                                "owner_hwnd": tray_return.owner_hwnd_for_validation(),
                                "icon_id": tray_return.icon_id_for_validation(),
                                // Keep the standard resolution fields present on
                                // lifecycle entries too: validation harnesses scan
                                // the whole JSONL log without schema-dependent
                                // filtering.
                                "resolution": "tray_return",
                                "target_kind": Option::<String>::None,
                                "title": Option::<String>::None,
                                "process_path": Option::<String>::None,
                                "matched": Option::<String>::None,
                                "ambiguous": false,
                            }));
                            cx.on_closed(move || drop(tray_return));
                        }
                        Err(error) => {
                            picker::append_picker_log(serde_json::json!({
                                "action": "tray_return_unavailable",
                                "detail": error,
                                "resolution": "tray_return",
                                "target_kind": Option::<String>::None,
                                "title": Option::<String>::None,
                                "process_path": Option::<String>::None,
                                "matched": Option::<String>::None,
                                "ambiguous": false,
                            }));
                        }
                    }
                } else {
                    picker::append_picker_log(serde_json::json!({
                        "action": "tray_return_disabled",
                        "detail": "minimize_to_tray preference is disabled",
                        "resolution": "tray_return",
                        "target_kind": Option::<String>::None,
                        "title": Option::<String>::None,
                        "process_path": Option::<String>::None,
                        "matched": Option::<String>::None,
                        "ambiguous": false,
                    }));
                }
                // The floating picker is a separate application. Give it the same
                // type as the main window without changing its colors or layout.
                cx.render(theme_scope(
                    ThemeOverride::new()
                        .with(tok::FONT_SANS, zgx_font_family(picker_settings.font_family))
                        .with(tok::FONT_MONO, FontFamily::from(UI_MONO)),
                    picker::picker_component(cx.window.clone()),
                ));
            })?;
        return Ok(());
    }

    // The two bundled OFL faces need neither a font install nor a web fetch.
    // ZGX still uses the platform font database for missing glyphs and faces.
    desktop_application()?
        .window(WindowOptions {
            title: "WCleaner".into(),
            titlebar: zgx_desktop::Titlebar::Inset,
            caption_height: Some(f64::from(precision::space::CAPTION_HEIGHT)),

            width: 1440.,
            height: 900.,
            min_size: Some((640., 480.)),

            ..Default::default()
        })
        .run(move |cx| {
            #[cfg(windows)]
            install_window_icons(cx);
            // Render the tree before creating any inventory worker or reading
            // preferences. Its painted-pixel contract uses the light theme.
            if fixture::current() == Some(fixture::Fixture::Tree) {
                let _ = cx.ui.theme().set(zgx::theme::LIGHT);
                cx.render(fixture_tree::fixture_tree_component());
                return;
            }
            let synthetic = fixture::current().is_some();
            let smoke = std::env::args().any(|arg| arg == "--smoke-test");

            let offset = cx.ui.signal(0.);
            let tools_offset = cx.ui.signal(0.);

            let ui_settings = fixture::live(wcleaner_core::settings::load_settings);
            let hidden_modules: Rc<Vec<String>> = Rc::new(ui_settings.hidden_modules.clone());
            set_font_scale(ui_settings.font_scale);
            let pattern = cx.ui.signal(precision::Pattern::from(&ui_settings));
            let theme_signal = cx.ui.signal(ui_settings.theme);
            let accent_signal = cx.ui.signal(ui_settings.accent_color);
            let font_family_signal = cx.ui.signal(ui_settings.font_family);
            // Live OS light/dark tracking: a background thread watches the
            // personalization key; a UI poller applies changes to the signal
            // so reactive palette closures re-resolve while following system.
            let system_dark_signal = cx.ui.signal(!synthetic && system_prefers_dark());
            if !synthetic {
                let dark_atomic =
                    std::sync::Arc::new(std::sync::atomic::AtomicBool::new(system_prefers_dark()));
                let dirty = std::sync::Arc::new(std::sync::atomic::AtomicBool::new(false));
                let watch_dark = dark_atomic.clone();
                let watch_dirty = dirty.clone();
                std::thread::spawn(move || {
                    wcleaner_windows::watch_system_theme_changes(watch_dark, watch_dirty)
                });
                let poll_signal = system_dark_signal.clone();
                cx.tasks.spawn(async move {
                    loop {
                        zgx::timer::sleep(std::time::Duration::from_millis(500)).await;
                        if dirty.swap(false, std::sync::atomic::Ordering::Acquire) {
                            let value = dark_atomic.load(std::sync::atomic::Ordering::Acquire);
                            poll_signal.set(value);
                        }
                    }
                });
            }
            // Home greets people by the first name on their Windows account. It is
            // only shown, never kept, and Home doesn't wait for it.
            let person = cx.ui.signal(None);
            if !synthetic {
                let (sender, receiver) = std::sync::mpsc::channel();
                std::thread::spawn(move || sender.send(wcleaner_windows::signed_in_first_name()));
                let known = person.clone();
                cx.tasks.spawn(async move {
                    // A domain controller can take its time; so does this.
                    loop {
                        match receiver.try_recv() {
                            Ok(name) => {
                                known.set(name);
                                break;
                            }
                            Err(std::sync::mpsc::TryRecvError::Disconnected) => break,
                            Err(std::sync::mpsc::TryRecvError::Empty) => {}
                        }
                        zgx::timer::sleep(std::time::Duration::from_millis(100)).await;
                    }
                });
            }
            // Precision's high-contrast canvas is black, so it needs the dark
            // glyph theme as well. Keep the selected font when following the OS.
            let initial_theme = resolve_live_theme(
                ui_settings.theme,
                system_dark_signal.get(),
                cx.ui.theme().system_preferences().increased_contrast,
            );
            let appearance_signal = cx.ui.signal(initial_theme);
            precision::configure(initial_theme, pattern.get(), ui_settings.accent_color);
            register_font_themes(cx.ui.theme());
            let initial_zgx_theme = zgx_font_theme_name(
                initial_theme,
                ui_settings.font_family,
                ui_settings.accent_color,
            );
            let _ = cx.ui.theme().set(&initial_zgx_theme);
            let widget_theme = {
                let theme = theme_signal.clone();
                let dark = system_dark_signal.clone();
                let font = font_family_signal.clone();
                let accent = accent_signal.clone();
                let appearance = appearance_signal.clone();
                let themes = cx.ui.theme().clone();
                move || {
                    let resolved = resolve_live_theme(
                        theme.get(),
                        dark.get(),
                        themes.system_preferences().increased_contrast,
                    );
                    if appearance.with_untracked(|current| *current != resolved) {
                        appearance.set(resolved);
                    }
                    let name = zgx_font_theme_name(resolved, font.get(), accent.get());
                    // Registered above. Theme, font, and accent apply together;
                    // retained widgets don't wait for the Windows theme poll.
                    let _ = themes.set(&name);
                }
            };
            let language: Rc<str> = Rc::from(ui_settings.language.as_str());
            // The picker's in-app search jump launches the shell with the
            // resolved product name pre-filled in the programs module.
            let search_seed = std::env::args()
                .skip_while(|arg| arg != "--programs-search")
                .nth(1);
            let autoruns_seed = std::env::args()
                .skip_while(|arg| arg != "--autoruns-search")
                .nth(1);
            // Validation hook: WCDESKTOP_START_MODULE overrides the start
            // module so harnesses can open a chosen surface directly instead
            // of depending on keyboard focus or accelerator delivery.
            let start_module_override = std::env::var("WCDESKTOP_START_MODULE").ok();
            let initial_module = match start_module_override.as_deref() {
                Some(id) => desktop_module_from_id(id),
                None => desktop_module_from_id(&ui_settings.start_module),
            };
            let initial_module = if synthetic || search_seed.is_some() {
                DesktopModule::Programs
            } else if autoruns_seed.is_some() {
                DesktopModule::Autoruns
            } else {
                initial_module
            };
            let module = cx.ui.signal(initial_module);
            let help_open = cx.ui.signal(false);
            let help_scroll = cx.ui.signal(0.);
            let help_open_panel = help_open.clone();
            let help_scroll_panel = help_scroll.clone();

            let query = cx.ui.signal(
                search_seed
                    .clone()
                    .or(autoruns_seed.clone())
                    .unwrap_or_default(),
            );

            let desktop_data = cx.ui.signal(DesktopData::empty());

            let (update_advisory, update_available_advisory) =
                if wcleaner_windows::standalone_updates_allowed() {
                    (
                        fixture::live(wcleaner_windows::read_update_recovery_notice)
                            .map(|notice| tr(&language, notice.message_key())),
                        fixture::live(startup_available_update_version)
                            .map(|version| trf(&language, "status.update-available", &[&version])),
                    )
                } else {
                    (None, None)
                };
            let expand_updates = !ui_settings.update_manifest_url.is_empty()
                || update_advisory.is_some()
                || update_available_advisory.is_some();
            let mut startup_advisories = Vec::new();
            if let Some(advisory) = update_advisory {
                startup_advisories.push(advisory);
            }
            if let Some(advisory) = update_available_advisory {
                startup_advisories.push(advisory);
            }
            let startup_advisories = Rc::new(startup_advisories);
            let inventory_status = cx.ui.signal(tr(&language, "status.inventory-loading"));
            let settings_status = cx.ui.signal(String::new());
            let update_ui = updates::UpdateUi {
                state: cx.ui.signal(updates::UpdateState::Idle),
                config_status: cx.ui.signal(String::new()),
                expanded: cx.ui.signal(expand_updates),
                manifest_url: cx.ui.signal(ui_settings.update_manifest_url.clone()),
                signer_thumbprint: cx.ui.signal(ui_settings.update_signer_thumbprint.clone()),
                update_key_id: cx.ui.signal(ui_settings.update_key_id.clone()),
                update_verifying_key: cx.ui.signal(ui_settings.update_verifying_key.clone()),
            };

            let scan_running = cx.ui.signal(false);

            let inventory_view_state = cx.ui.signal(programs::initial_state(fixture::live(
                wcleaner_core::inventory_view::load_inventory_view_state,
            )));
            if fixture::current().is_none() {
                let save_status = inventory_status.clone();
                cx.tasks.spawn(async move {
                    loop {
                        zgx::timer::sleep(Duration::from_millis(500)).await;
                        if let Some(error) = programs::take_inventory_view_state_save_error() {
                            save_status
                                .set(format!("Inventory view preference was not saved: {error}"));
                        }
                    }
                });
            }
            let focused_program = cx.ui.signal(None::<String>);
            let inspector_scroll = cx.ui.signal(0.0_f32);
            let search_handle = precision::ViewRef::default();
            let home_search = precision::ViewRef::default();
            let actions_open = cx.ui.signal(false);
            let autoruns_tab = cx.ui.signal(0usize);
            let extensions_tab = cx.ui.signal(0usize);
            let hunter_selected = cx.ui.signal(None::<String>);
            let programs_route = (!synthetic && !hidden_modules.iter().any(|m| m == "programs"))
                .then(|| (module.clone(), query.clone()));
            let hunter_offset = cx.ui.signal(0.0_f32);
            let apps_offset = cx.ui.signal(0.0_f32);
            let history_offset = cx.ui.signal(0.0_f32);
            let extensions_offset = cx.ui.signal(0.0_f32);
            let privacy_offset = cx.ui.signal(0.0_f32);
            let backup_offset = cx.ui.signal(0.0_f32);
            let junk_offset = cx.ui.signal(0.0_f32);
            let autoruns_offset = cx.ui.signal(0.0_f32);
            let inventory_group_input = cx.ui.signal(String::new());
            let inventory_comment_input = programs::NoteDraft::new(cx.ui.signal(String::new()));

            let armed_uninstall = cx.ui.signal(None::<String>);

            let cancel_state = Rc::new(RefCell::new(None::<Arc<AtomicBool>>));

            let pool_result = BackgroundPool::new(2, 4);
            let review_revision = cx.ui.signal(0_u64);
            let exec_context = fixture::live(|| pool_result.as_ref().ok()).map(|pool| {
                Rc::new(DesktopExec {
                    #[cfg(windows)]
                    program_icons: programs::ProgramIcons::new(),
                    dialogs: cx.dialogs.clone(),
                    export_visible_columns: cx.ui.signal(false),
                    focused_program: focused_program.clone(),
                    review: leftovers::ReviewUi::new(review_revision.clone(), cx.ui.signal(0.)),
                    cleanup: precision_cleanup::CleanupUi::new(
                        cx.ui.signal(0_u64),
                        cx.ui.signal(0_f32),
                        cx.ui.signal(Vec::<bool>::new()),
                        module.clone(),
                        query.clone(),
                        !hidden_modules.iter().any(|id| id == "history"),
                    ),
                    bulk: programs::bulk::BulkUi::new(cx.ui.signal(0_u64), cx.ui.signal(0_f32)),
                    pool: pool.clone(),
                    tasks: cx.tasks.clone(),
                    data: desktop_data.clone(),
                    inventory_view: inventory_view_state.clone(),
                    status: inventory_status.clone(),
                    running: scan_running.clone(),
                    unsigned_uninstall: cx.ui.signal(None),
                    cancel_state: cancel_state.clone(),
                })
            });
            let trace_ui = TraceUi {
                dialogs: cx.dialogs.clone(),
                tasks: cx.tasks.clone(),
                rename_input: cx.ui.signal(String::new()),
                monitor_path: cx.ui.signal(String::new()),
                monitor_artifact: Arc::new(std::sync::Mutex::new(None)),
                monitor_revision: cx.ui.signal(0_u64),
                detail_state: Arc::new(std::sync::Mutex::new(TraceDetailState::default())),
                detail_revision: cx.ui.signal(0_u64),
                detail_scroll: cx.ui.signal(0.0_f32),
                list_scroll: cx.ui.signal(0.0_f32),
                armed_delete: cx.ui.signal(None::<String>),
            };
            let settings_ui = SettingsUiState {
                runtime: cx.ui.runtime.clone(),
                accent: accent_signal.clone(),
                surface: pattern.clone(),
                reduce_motion: cx.ui.signal(ui_settings.reduce_motion),
                dialogs: cx.dialogs.clone(),
                tasks: cx.tasks.clone(),
                revision: cx.ui.signal(0_u64),
                scroll: cx.ui.signal(0.0_f32),
                cached_settings: Rc::new(RefCell::new(None)),
            };
            // Shared by F5, the action bar and the Actions menu.
            let mut refresh: Rc<dyn Fn()> = Rc::new(|| ());
            let refresh_control = match pool_result {
                Ok(pool) => {
                    let pool_retained = pool.clone();

                    cx.on_closed(move || {
                        programs::flush_inventory_view_state_save();
                        drop(pool_retained);
                    });

                    start_desktop_inventory_load(
                        &pool,
                        &cx.tasks,
                        desktop_data.clone(),
                        inventory_status.clone(),
                        scan_running.clone(),
                        inventory_view_state.clone(),
                        cancel_state.clone(),
                    );
                    let refresh_pool = pool.clone();
                    let refresh_tasks = cx.tasks.clone();
                    let refresh_exec = exec_context.clone();
                    let refresh_data = desktop_data.clone();
                    let refresh_status = inventory_status.clone();
                    let refresh_running = scan_running.clone();
                    let refresh_view = inventory_view_state.clone();
                    let refresh_cancel = cancel_state.clone();
                    refresh = Rc::new(move || {
                        if !refresh_running.with_untracked(|busy| *busy)
                            && let Some(exec) = &refresh_exec
                        {
                            exec.cleanup.rescan();
                        }
                        start_desktop_inventory_load(
                            &refresh_pool,
                            &refresh_tasks,
                            refresh_data.clone(),
                            refresh_status.clone(),
                            refresh_running.clone(),
                            refresh_view.clone(),
                            refresh_cancel.clone(),
                        );
                    });

                    let cancel_button_state = cancel_state.clone();
                    let cancel_cleanup = exec_context.as_ref().map(|exec| exec.cleanup.clone());

                    let cancel_status = inventory_status.clone();

                    let cancel_running = scan_running.clone();

                    let stop = tr(&language, "action.cancel-scan");
                    let watch_theme = appearance_signal.clone();
                    let watch_accent = accent_signal.clone();
                    let watch_pattern = pattern.clone();
                    let watch_running = scan_running.clone();
                    switch(
                        move || {
                            (
                                watch_theme.get(),
                                watch_pattern.get(),
                                watch_accent.get(),
                                watch_running.get(),
                            )
                        },
                        move |(theme, pattern, accent, working), _| {
                            precision::configure(theme, pattern, accent);
                            let c = precision::colors();
                            if working && cancel_button_state.borrow().is_some() {
                                let state = cancel_button_state.clone();
                                let running = cancel_running.clone();
                                let status = cancel_status.clone();
                                let cleanup = cancel_cleanup.clone();
                                return precision::action(stop.clone())
                                    .text_color(rgb(c.danger))
                                    .on_click(move || {
                                        if !running.with_untracked(|v| *v) {
                                            return;
                                        }
                                        if let Some(token) = state.borrow().as_ref() {
                                            token.store(true, Ordering::Release);
                                        } else {
                                            return;
                                        }
                                        if let Some(cleanup) = &cleanup {
                                            cleanup.clear_receipt();
                                        }
                                        running.set(false);
                                        status.set(tr(
                                            &fixture::live(wcleaner_core::settings::load_settings)
                                                .language,
                                            "status.cancellation-requested",
                                        ));
                                    });
                            }
                            // Per-module refresh actions and F5 share one pipeline.
                            // Only a running cancellation belongs in the title bar.
                            div().hidden()
                        },
                    )
                }

                Err(error) => {
                    inventory_status.set(wcleaner_core::resources::trf(
                        &fixture::live(wcleaner_core::settings::load_settings).language,
                        "status.inventory-worker-error",
                        &[&error.to_string()],
                    ));

                    precision::action(tr(&language, "action.refresh-unavailable")).disabled(true)
                }
            };

            let content_data = desktop_data.clone();

            let content_status = inventory_status.clone();
            let content_settings_status = settings_status.clone();
            let tuple_settings_status = content_settings_status.clone();
            let tuple_settings_revision = settings_ui.revision.clone();
            let motion_setting = settings_ui.reduce_motion.clone();

            let diagnostics = support::Review {
                state: cx.ui.signal(support::State::Idle),
                scroll: cx.ui.signal(0.0f32),
            };
            let tuple_diag_state = diagnostics.state.clone();

            let content_update_ui = update_ui.clone();
            let tuple_update_state = update_ui.state.clone();
            let tuple_update_expanded = update_ui.expanded.clone();
            let tuple_update_config_status = update_ui.config_status.clone();

            let content_offset = offset.clone();

            let content_query = query.clone();

            let content_module = module.clone();

            let content_exec = exec_context.clone();

            let content_armed = armed_uninstall.clone();

            let content_trace_ui = trace_ui.clone();

            let content_settings_ui = settings_ui.clone();

            let content_inventory_view = inventory_view_state.clone();

            let content_inventory_group_input = inventory_group_input.clone();

            let content_inventory_comment_input = inventory_comment_input.clone();

            let content_trace_ui_key = content_trace_ui.clone();
            let content_armed_key = content_armed.clone();

            // Preserve the established Ctrl+digit bindings across sidebar regrouping; F5 refreshes inventories through the exact same pipeline
            // as the Refresh button. Unhandled keystrokes bubble unchanged.
            let module_visible = |module_kind: &DesktopModule| {
                !synthetic
                    && !hidden_modules
                        .iter()
                        .any(|hidden| desktop_module_from_id(hidden) == *module_kind)
            };
            let modules_in_order = [
                DesktopModule::Programs,
                DesktopModule::Hunter,
                DesktopModule::WindowsApps,
                DesktopModule::OperationHistory,
                DesktopModule::BrowserExtensions,
                DesktopModule::BrowserCleaner,
                DesktopModule::Backups,
                DesktopModule::JunkFiles,
                DesktopModule::Tools,
                DesktopModule::Autoruns,
            ]
            .into_iter()
            .filter(|module_kind| module_visible(module_kind))
            .collect::<Vec<_>>();
            let control = zgx::input::Modifiers {
                control: true,
                ..Default::default()
            };
            let alt = zgx::input::Modifiers {
                alt: true,
                ..Default::default()
            };
            let control_alt = zgx::input::Modifiers {
                control: true,
                alt: true,
                ..Default::default()
            };
            let digit_keys = ["1", "2", "3", "4", "5", "6", "7", "8", "9", "0"];
            let help_open_action = help_open.clone();
            let mut keymap = zgx::actions::Keymap::new()
                .bind(
                    zgx::actions::KeyBinding::new(
                        [zgx::actions::Keystroke::new(
                            zgx::input::Key::Character("f".into()),
                            control,
                        )],
                        zgx::actions::Action::new(FocusSearchAction),
                    )
                    .expect("single-stroke search binding"),
                )
                .bind(
                    zgx::actions::KeyBinding::new(
                        [zgx::actions::Keystroke::new(
                            zgx::input::Key::Character("k".into()),
                            control,
                        )],
                        zgx::actions::Action::new(OpenActionsAction),
                    )
                    .expect("single-stroke actions binding"),
                )
                .bind(
                    zgx::actions::KeyBinding::new(
                        [zgx::actions::Keystroke::new(
                            zgx::input::Key::Function(5),
                            zgx::input::Modifiers::default(),
                        )],
                        zgx::actions::Action::new(RefreshInventoryAction),
                    )
                    .expect("single-stroke F5 binding"),
                )
                .bind(
                    zgx::actions::KeyBinding::new(
                        [zgx::actions::Keystroke::new(
                            zgx::input::Key::Function(1),
                            zgx::input::Modifiers::default(),
                        )],
                        zgx::actions::Action::new(ToggleHelpAction),
                    )
                    .expect("single-stroke F1 binding"),
                )
                .bind(
                    zgx::actions::KeyBinding::new(
                        [zgx::actions::Keystroke::new(
                            zgx::input::Key::Character("r".into()),
                            control,
                        )],
                        zgx::actions::Action::new(RefreshInventoryAction),
                    )
                    .expect("single-stroke Ctrl+R binding"),
                )
                .bind(
                    zgx::actions::KeyBinding::new(
                        [zgx::actions::Keystroke::new(
                            zgx::input::Key::Character("l".into()),
                            control,
                        )],
                        zgx::actions::Action::new(InstallProgramsAction),
                    )
                    .expect("single-stroke Ctrl+L binding"),
                )
                .bind(
                    zgx::actions::KeyBinding::new(
                        [zgx::actions::Keystroke::new(
                            zgx::input::Key::Character("x".into()),
                            alt,
                        )],
                        zgx::actions::Action::new(CloseApplicationAction),
                    )
                    .expect("single-stroke Alt+X binding"),
                );
            // A ZGX action discards the physical key's repeat flag. Handle
            // Ctrl+U as a raw key below; a held key must never confirm.
            let uninstall_available = module_visible(&DesktopModule::Programs);
            let install_available = module_visible(&DesktopModule::TraceLogs);
            if module_visible(&DesktopModule::TraceLogs) {
                keymap = keymap.bind(
                    zgx::actions::KeyBinding::new(
                        [zgx::actions::Keystroke::new(
                            zgx::input::Key::Character("t".into()),
                            control_alt,
                        )],
                        zgx::actions::Action::new(SwitchModuleAction(DesktopModule::TraceLogs)),
                    )
                    .expect("single-stroke Ctrl+Alt+T binding"),
                );
            }
            for (key, module_kind) in [
                ("u", DesktopModule::Programs),
                ("h", DesktopModule::Hunter),
                ("w", DesktopModule::WindowsApps),
                ("r", DesktopModule::BrowserExtensions),
                ("a", DesktopModule::Autoruns),
                ("j", DesktopModule::JunkFiles),
                ("t", DesktopModule::Tools),
                ("b", DesktopModule::Backups),
                ("o", DesktopModule::Settings),
            ] {
                if !module_visible(&module_kind) {
                    continue;
                }
                keymap = keymap.bind(
                    zgx::actions::KeyBinding::new(
                        [zgx::actions::Keystroke::new(
                            zgx::input::Key::Character(key.into()),
                            alt,
                        )],
                        zgx::actions::Action::new(SwitchModuleAction(module_kind)),
                    )
                    .expect("single-stroke Alt module binding"),
                );
            }
            for (index, module_kind) in modules_in_order.iter().enumerate() {
                let Some(digit) = digit_keys.get(index) else {
                    break;
                };
                keymap = keymap.bind(
                    zgx::actions::KeyBinding::new(
                        [zgx::actions::Keystroke::new(
                            zgx::input::Key::Character((*digit).into()),
                            control,
                        )],
                        zgx::actions::Action::new(SwitchModuleAction(module_kind.clone())),
                    )
                    .expect("single-stroke module binding"),
                );
            }
            let shortcut_window = cx.window.clone();
            let shortcut_module = module.clone();
            let install_module = module.clone();
            let install_exec = exec_context.clone();
            let install_trace_ui = trace_ui.clone();
            let uninstall_module = module.clone();
            let uninstall_exec = exec_context.clone();
            let uninstall_query = query.clone();
            let uninstall_status = inventory_status.clone();
            let uninstall_language = language.clone();
            let shortcut_refresh = refresh.clone();
            let shortcut_actions = actions_open.clone();
            let shortcut_home_search = home_search.clone();
            let review_exec = exec_context.clone();
            let review_module = module.clone();
            let review_query = query.clone();
            let review_armed = armed_uninstall.clone();
            let inventory_view_for_key = content_inventory_view.clone();
            let theme_key = appearance_signal.clone();
            let accent_key = accent_signal.clone();
            let pattern_key = pattern.clone();
            let program_key = focused_program.clone();
            let tab_key = autoruns_tab.clone();
            let extensions_key = extensions_tab.clone();
            let hunter_key = hunter_selected.clone();
            let export_key = exec_context.clone();
            let review_is_open = {
                let exec = exec_context.clone();
                move || exec.as_ref().is_some_and(|exec| exec.review.is_open())
            };
            let key_help = help_open.clone();
            let key_actions = actions_open.clone();
            let review_language = language.clone();
            let shell = precision::Shell {
                module: module.clone(),
                query: query.clone(),
                home_query: cx.ui.signal(String::new()),
                status: inventory_status.clone(),
                advisories: startup_advisories.clone(),
                data: desktop_data.clone(),
                language: language.clone(),
                hidden_modules,
                theme: appearance_signal.clone(),
                accent: accent_signal.clone(),
                help_open: help_open.clone(),
                actions_open: actions_open.clone(),
                pattern: pattern.clone(),
                search: search_handle.clone(),
                home_search,
                inventory_view: inventory_view_state.clone(),
                focused_program: focused_program.clone(),
                synthetic,
                elevated: fixture::live(wcleaner_windows::current_process_is_elevated),
                person: person.clone(),
            };
            let action_ui = actions::ActionUi {
                shell: shell.clone(),
                exec: exec_context.clone(),
                armed: armed_uninstall.clone(),
                refresh,
                told: Rc::default(),
            };
            let guard = {
                let cleanup_exec = exec_context.clone();
                let armed = armed_uninstall.clone();
                let route = module.clone();
                let filter = query.clone();
                let rows = desktop_data.clone();
                let state = inventory_view_state.clone();
                let focused = focused_program.clone();
                let help = help_open.clone();
                let trace = trace_ui.armed_delete.clone();
                move || {
                    // Single-action confirmations are never portable across
                    // filters, inspections, navigation or inventory revisions.
                    let page = route.get();
                    let search = filter.get().to_lowercase();
                    state.with(|_| ());
                    focused.with(|_| ());
                    help.with(|_| ());
                    armed.set(None);
                    rows.with(|data| {
                        if let Some(exec) = &cleanup_exec {
                            exec.cleanup.invalidate(data);
                            exec.bulk.invalidate(&page, &search, data.revision);
                        }
                    });
                    trace.set(None);
                }
            };
            // A result belongs to the page it was shown on, and a new search
            // starts at its first match.
            let follow = {
                let route = module.clone();
                let filter = query.clone();
                let status = inventory_status.clone();
                let busy = scan_running.clone();
                let offsets = [
                    offset.clone(),
                    hunter_offset.clone(),
                    apps_offset.clone(),
                    history_offset.clone(),
                    extensions_offset.clone(),
                    privacy_offset.clone(),
                    backup_offset.clone(),
                    junk_offset.clone(),
                    autoruns_offset.clone(),
                    tools_offset.clone(),
                    trace_ui.list_scroll.clone(),
                ];
                let mut last = None::<(DesktopModule, String)>;
                move || {
                    let now = (route.get(), filter.get());
                    let Some(before) = last.replace(now.clone()) else {
                        return;
                    };
                    if before.0 != now.0
                        && !busy.with_untracked(|busy| *busy)
                        && status.with_untracked(|status| !status.is_empty())
                    {
                        status.set(String::new());
                    }
                    if before.1 != now.1 {
                        for offset in &offsets {
                            offset.set(0.);
                        }
                    }
                }
            };
            // ZGX resolves typed keybindings from scene.root() until the first
            // control has focus. Binding to a child lost F1/F5/Ctrl+K at startup
            // and after a focused module was unmounted. Keep these guards for
            // exactly the mounted workspace lifetime; a modal's focus scope
            // prevents this keymap from reaching the background.
            let root = cx.ui.scene.borrow().root();
            let root_keys = cx.ui.input.bind_keys(root, keymap);
            let root_listener = cx.ui.input.listen(root, move |event| {
                use zgx::input::{EventPhase, InputEvent};
                if event.phase == EventPhase::Capture || review_is_open() {
                    return;
                }
                if uninstall_available && programs::uninstall_shortcut(&event.event) {
                    if uninstall_module.with_untracked(|m| *m != DesktopModule::Programs)
                        || help_open_action.with_untracked(|open| *open)
                    {
                        uninstall_status
                            .set(tr(&uninstall_language, "programs.uninstall-wrong-module"));
                    } else if let Some(exec) = &uninstall_exec
                        && !exec.bulk.is_open()
                    {
                        let chosen = programs::bulk::chosen(exec, &uninstall_query);
                        programs::bulk::open(exec, &uninstall_query, &uninstall_language, chosen);
                    }
                    event.prevent_default();
                    event.stop_propagation();
                    return;
                }
                let InputEvent::Action(action) = &event.event else {
                    return;
                };
                if let Some(switch) = action.downcast_ref::<SwitchModuleAction>() {
                    help_open_action.set(false);
                    shortcut_module.set(switch.0.clone());
                } else if action.downcast_ref::<ToggleHelpAction>().is_some() {
                    help_open_action.set(!help_open_action.get());
                } else if action.downcast_ref::<FocusSearchAction>().is_some() {
                    help_open_action.set(false);
                    let home =
                        !synthetic && shortcut_module.with_untracked(|m| *m == DesktopModule::Home);
                    let field = if home {
                        &shortcut_home_search
                    } else {
                        &search_handle
                    };
                    if let Some(search) = field.borrow().clone() {
                        search.focus();
                        search.select_all();
                    }
                } else if action.downcast_ref::<OpenActionsAction>().is_some() {
                    // Home has its own list, and Help must not stay underneath.
                    if synthetic || shortcut_module.with_untracked(|m| *m != DesktopModule::Home) {
                        help_open_action.set(false);
                        shortcut_actions.set(true);
                    }
                } else if action.downcast_ref::<CloseApplicationAction>().is_some() {
                    shortcut_window.request_close();
                } else if action.downcast_ref::<InstallProgramsAction>().is_some()
                    && install_available
                {
                    help_open_action.set(false);
                    install_module.set(DesktopModule::TraceLogs);
                    if let Some(exec) = &install_exec {
                        spawn_trace_installer_dialog(exec.clone(), install_trace_ui.clone());
                    }
                } else if action.downcast_ref::<RefreshInventoryAction>().is_some() {
                    shortcut_refresh();
                } else {
                    return;
                }
                event.prevent_default();
                event.stop_propagation();
            });

            let view = cx.render(
                column()
                    .w_full()
                    .h_full()
                    // Replacing the review page can unmount the focused row.
                    .takes_unfocused_keys()
                    .on_event(move |cx| {
                        if cx.phase != zgx::input::EventPhase::Bubble
                            && !key_help.with_untracked(|open| *open)
                            && !key_actions.with_untracked(|open| *open)
                            && let Some(exec) = &review_exec
                            && !exec.review.is_open()
                            && match review_module.with_untracked(Clone::clone) {
                                DesktopModule::Programs => programs::bulk::key(
                                    exec,
                                    &review_query,
                                    &review_armed,
                                    &review_language,
                                    &cx.event,
                                ),
                                DesktopModule::JunkFiles => {
                                    precision_cleanup::key(exec, &review_language, &cx.event)
                                }
                                _ => false,
                            }
                        {
                            cx.prevent_default();
                            cx.stop_propagation();
                            return;
                        }
                        if cx.phase != zgx::input::EventPhase::Bubble
                            && !key_help.with_untracked(|open| *open)
                            && let Some(command) = leftovers::shortcut(&cx.event)
                            && review_module.with_untracked(|m| *m == DesktopModule::Programs)
                            && let Some(exec) = &review_exec
                            && exec.review_command(command, &review_query, &review_armed)
                        {
                            cx.prevent_default();
                            cx.stop_propagation();
                        }
                    })
                    .child(component(move |scope| {
                        scope.retain(root_keys);
                        scope.retain(root_listener);
                        scope.retain(scope.runtime().effect(guard));
                        scope.retain(scope.runtime().effect(follow));
                        scope.retain(scope.runtime().effect(widget_theme));
                        let motion =
                            motion::Motion::new(scope, &shell, motion_setting, scan_running);
                        let turn = motion.page();
                        let help_shell = shell.clone();
                        let help_revision = review_revision.clone();
                        let help_exec = content_exec.clone();
                        let help_language = language.clone();
                        // Own Help outside the workspace switch so background
                        // refreshes cannot interrupt its slide or reset its editor.
                        let help_drawer = zgx::compose::switch_keeping_focus(
                            move || {
                                help_revision.with(|_| ());
                                let blocked =
                                    help_exec.as_ref().is_some_and(|exec| exec.review.is_open());
                                (
                                    if synthetic {
                                        DesktopModule::Programs
                                    } else {
                                        help_shell.module.get()
                                    },
                                    (
                                        help_shell.theme.get(),
                                        help_shell.pattern.get(),
                                        help_shell.accent.get(),
                                    ),
                                    blocked,
                                )
                            },
                            move |(module, (theme, pattern, accent), blocked), _| {
                                if blocked {
                                    help_open_panel.set(false);
                                    return div().hidden();
                                }
                                precision::configure(theme, pattern, accent);
                                help_content::help_panel(
                                    module_help_ids(&module),
                                    &module,
                                    help_open_panel.clone(),
                                    help_scroll_panel.clone(),
                                    &help_language,
                                )
                            },
                        );
                        let desktop = precision::precision_shell(
                            shell,
                            refresh_control,
                            zgx::compose::switch_keeping_focus(
                                move || {
                                    (
                                        (
                                            // Validate the Programs view only. Neither an environment
                                            // override nor navigation may open a live module here.
                                            if synthetic {
                                                DesktopModule::Programs
                                            } else {
                                                content_module.get()
                                            },
                                            content_query.get().to_lowercase(),
                                            content_data.get(),
                                            content_status.get(),
                                            (
                                                tuple_settings_status.get(),
                                                tuple_settings_revision.get(),
                                            ),
                                            (
                                                review_revision.get(),
                                                export_key.as_ref().map(|e| {
                                                    (
                                                        e.cleanup.revision.get(),
                                                        e.bulk.revision.get(),
                                                    )
                                                }),
                                            ),
                                            tuple_diag_state.get(),
                                            (
                                                tuple_update_state.get(),
                                                tuple_update_expanded.get(),
                                                tuple_update_config_status.get(),
                                            ),
                                        ),
                                        inventory_view_for_key.get(),
                                        (theme_key.get(), pattern_key.get(), accent_key.get()),
                                        (
                                            content_trace_ui_key.detail_revision.get(),
                                            content_trace_ui_key.monitor_revision.get(),
                                            content_trace_ui_key.armed_delete.get(),
                                            content_armed_key.get(),
                                            program_key.get(),
                                            (tab_key.get(), extensions_key.get(), hunter_key.get()),
                                            export_key.as_ref().is_some_and(|exec| {
                                                exec.export_visible_columns.get()
                                            }),
                                        ),
                                    )
                                },
                                move |(
                                    (
                                        selected,
                                        search,
                                        data,
                                        _,
                                        (settings_status_text, _),
                                        _,
                                        diag_state,
                                        (update_state, _, _),
                                    ),
                                    _,
                                    (live_theme, live_pattern, live_accent),
                                    _,
                                ),
                                      cx| {
                                    precision::configure(live_theme, live_pattern, live_accent);
                                    let review = if let Some(exec) = &content_exec {
                                        if selected != DesktopModule::Programs {
                                            exec.review.close();
                                            None
                                        } else {
                                            exec.review_view(cx, &language)
                                        }
                                    } else {
                                        None
                                    };
                                    let page = match selected {
                                        // The shell draws Home. Mount no tool
                                        // behind it that nobody asked for.
                                        DesktopModule::Home => div().hidden(),
                                        DesktopModule::Programs => {
                                            programs::inventory_list_filtered(
                                                data.entries.clone(),
                                                data.entries_metadata.clone(),
                                                data.inventory_error.clone(),
                                                data.inventory_merge,
                                                &search,
                                                content_offset.clone(),
                                                inventory_status.clone(),
                                                content_inventory_view.clone(),
                                                content_inventory_group_input.clone(),
                                                content_inventory_comment_input.clone(),
                                                content_exec.clone(),
                                                content_armed.clone(),
                                                &language,
                                                focused_program.clone(),
                                                inspector_scroll.clone(),
                                            )
                                        }

                                        DesktopModule::Hunter => hunter_windows_list(
                                            data.hunter_windows.clone(),
                                            &search,
                                            content_exec.clone(),
                                            content_armed.clone(),
                                            &language,
                                            hunter_offset.clone(),
                                            programs_route.clone(),
                                            hunter_selected.clone(),
                                        ),

                                        DesktopModule::WindowsApps => windows_apps_list(
                                            data.windows_apps.clone(),
                                            &search,
                                            content_exec.clone(),
                                            content_armed.clone(),
                                            &language,
                                            apps_offset.clone(),
                                        ),

                                        DesktopModule::OperationHistory => operation_history_list(
                                            data.operation_history.clone(),
                                            data.operation_history_error.clone(),
                                            &search,
                                            &language,
                                            history_offset.clone(),
                                        ),

                                        DesktopModule::BrowserExtensions => {
                                            browser_extensions_list(
                                                data.browser_inventory.clone(),
                                                &search,
                                                content_exec.clone(),
                                                content_armed.clone(),
                                                &language,
                                                extensions_offset.clone(),
                                                extensions_tab.clone(),
                                            )
                                        }

                                        DesktopModule::BrowserCleaner => browser_privacy_list(
                                            data.privacy_rows.clone(),
                                            &search,
                                            content_exec.clone(),
                                            content_armed.clone(),
                                            &language,
                                            privacy_offset.clone(),
                                        ),

                                        DesktopModule::Backups => backup_list(
                                            data.backup_rows.clone(),
                                            &search,
                                            content_exec.clone(),
                                            content_armed.clone(),
                                            &language,
                                            backup_offset.clone(),
                                        ),

                                        DesktopModule::JunkFiles => precision_cleanup::page(
                                            content_exec.as_ref(),
                                            &language,
                                            || {
                                                junk_files_list(
                                                    data.junk_inventory.clone(),
                                                    &search,
                                                    content_exec.clone(),
                                                    &language,
                                                    junk_offset.clone(),
                                                )
                                            },
                                        ),

                                        DesktopModule::Tools => windows_tools_list(
                                            tools_offset.clone(),
                                            data.tools.clone(),
                                            data.tools_error.clone(),
                                            &search,
                                            content_exec.clone(),
                                            &language,
                                        ),

                                        DesktopModule::Autoruns => autoruns_list(
                                            data.autoruns.clone(),
                                            data.services.clone(),
                                            data.scheduled_tasks.clone(),
                                            &search,
                                            content_exec.clone(),
                                            &language,
                                            autoruns_offset.clone(),
                                            autoruns_tab.clone(),
                                        ),

                                        DesktopModule::TraceLogs => trace_logs_list(
                                            data.trace_logs.clone(),
                                            data.trace_logs_error.as_deref(),
                                            &search,
                                            TraceListContext {
                                                exec: content_exec.clone(),
                                                trace_ui: Some(content_trace_ui.clone()),
                                                armed_uninstall: content_armed.clone(),
                                            },
                                            &language,
                                        ),
                                        DesktopModule::Settings => settings_view(
                                            content_settings_status.clone(),
                                            &settings_status_text,
                                            theme_signal.clone(),
                                            font_family_signal.clone(),
                                            content_settings_ui.clone(),
                                            &language,
                                            SettingsPanels {
                                                diagnostics: diagnostics.panel(
                                                    &diag_state,
                                                    content_exec.as_deref(),
                                                    &language,
                                                ),
                                                updates: content_update_ui.panel(
                                                    &update_state,
                                                    content_exec.as_deref(),
                                                    &language,
                                                ),
                                            },
                                            pattern.clone(),
                                        ),
                                    };
                                    let mut page = precision::work_area(&selected, page);
                                    if let Some(portal) = review {
                                        page = page.child(portal);
                                    }
                                    page
                                },
                            )
                            .grow()
                            .min_w(0.)
                            .min_h(0.)
                            .flex_basis(0.)
                            .overflow_hidden()
                            .reactive_style(turn),
                            action_ui.bar(),
                            column().child(help_drawer).child(action_ui.palette()),
                        );
                        provide(motion, desktop)
                    })),
            );

            if smoke {
                let scene = cx.ui.scene.clone();

                let semantics = cx.ui.semantics.clone();

                cx.on_closed(move || {
                    if let Some(node) = view.find("inventory-list") {
                        println!("SMOKE inventory_bounds {:?}", scene.borrow().bounds(node));

                        println!(
                            "SMOKE inventory_semantics {:?}",
                            semantics.borrow().get(node)
                        );
                    } else {
                        println!("SMOKE inventory-list node missing");
                    }

                    // Validation hook: with WCDESKTOP_DUMP_TREE set, print every
                    // semantic label in the tree so harnesses can assert rendered
                    // localized content rather than compile-time wiring alone.
                    if std::env::var_os("WCDESKTOP_DUMP_TREE").is_some() {
                        let scene = scene.borrow();
                        let semantics = semantics.borrow();
                        let mut labels = Vec::new();
                        let mut stack = vec![scene.root()];
                        while let Some(id) = stack.pop() {
                            if let Some(node) =
                                semantics.get(id).filter(|node| !node.label.is_empty())
                            {
                                labels.push(node.label.clone());
                            }
                            stack.extend(scene.children(id).iter().copied());
                        }
                        labels.sort();
                        labels.dedup();
                        println!("SMOKE tree_labels {}", labels.join(" | "));
                    }
                });

                let window = cx.window.clone();

                let frames = cx.frames.clone();

                let offset = offset.clone();

                let data_ready = desktop_data.clone();

                cx.tasks.spawn(async move {
                    for _ in 0..100 {
                        if data_ready.with_untracked(|data| data.revision != 0) {
                            break;
                        }

                        zgx::timer::sleep(Duration::from_millis(50)).await;
                    }

                    zgx::timer::sleep(Duration::from_millis(100)).await;

                    let memory_before = wcleaner_windows::current_process_memory_usage().ok();

                    let measurement = measure_scrolling_frames(&frames, offset, 2.5).await;

                    let memory_after = wcleaner_windows::current_process_memory_usage().ok();

                    println!(
                        "SMOKE frames={} fps={:.1} max_frame_gap_ms={:.2}",
                        measurement.frames,
                        measurement.frames_per_second,
                        measurement.max_frame_gap_ms
                    );

                    if let (Some(before), Some(after)) = (memory_before, memory_after) {
                        println!(
                            "SMOKE memory_before_bytes={} memory_after_bytes={} peak_bytes={}",
                            before.working_set_bytes,
                            after.working_set_bytes,
                            after.peak_working_set_bytes
                        );
                    }

                    window.close();
                });
            }
        })
}

struct FrameMeasurement {
    frames: usize,

    frames_per_second: f64,

    max_frame_gap_ms: f64,
}

async fn measure_scrolling_frames(
    frames: &FrameClock,

    offset: Signal<f32>,

    seconds: f64,
) -> FrameMeasurement {
    let first = frames.next().await;

    let mut last = first;

    let mut count = 0usize;

    let mut max_gap = std::time::Duration::ZERO;

    while (last.time - first.time).as_secs_f64() < seconds {
        let frame = frames.next().await;

        max_gap = max_gap.max(frame.time - last.time);

        count += 1;

        offset.set((count % 10_000) as f32 * 44.);

        last = frame;
    }

    let elapsed = (last.time - first.time).as_secs_f64().max(0.001);

    FrameMeasurement {
        frames: count,

        frames_per_second: count as f64 / elapsed,

        max_frame_gap_ms: max_gap.as_secs_f64() * 1000.,
    }
}

pub(crate) fn default_junk_scan_roots() -> Vec<std::path::PathBuf> {
    let mut roots = Vec::new();
    if let Some(temp) = std::env::var_os("TEMP") {
        let temp = std::path::PathBuf::from(temp);
        if !temp.as_os_str().is_empty() {
            roots.push(temp);
        }
    }
    let windows_temp = std::path::PathBuf::from(r"C:\Windows\Temp");
    if !roots.contains(&windows_temp) {
        roots.push(windows_temp);
    }
    roots
}

/// Installers and build tools leave deep trees with tens of thousands of files
/// in Temp. A lower limit stopped before most of the junk was seen.
const JUNK_SCAN_ENTRIES: usize = 250_000;
const JUNK_SCAN_DEPTH: usize = 16;

fn load_junk_inventory(cancel: Arc<AtomicBool>) -> JunkInventory {
    let roots = default_junk_scan_roots();

    let scan_roots = roots
        .into_iter()
        .map(|path| {
            wcleaner_scanner::FileScanRoot::owned_install_path(path, "default junk scan root")
        })
        .collect();

    let patterns = wcleaner_junk::default_patterns();
    let report = wcleaner_junk::scan_junk_roots(
        &wcleaner_scanner::FileScanOptions {
            roots: scan_roots,

            intensity: wcleaner_core::ScanIntensity::Safe,

            custom_exclusions: Vec::new(),

            max_depth: JUNK_SCAN_DEPTH,

            max_entries: JUNK_SCAN_ENTRIES,

            cancel_after_entries: None,

            cancel_requested: Some(cancel),
        },
        &patterns,
    );

    let mut preview = wcleaner_junk::build_junk_preview(&report, &patterns, &[], None);
    preview.sort_candidates(wcleaner_junk::JunkPreviewSort::Size);

    // The seed binds this execution to the exact automatic scan-result set:
    // approval is meaningless if the discovered set changed underneath it.
    // Rows shown only for manual review are deliberately outside both the
    // targets and the eligible byte total.
    // Other scanned regular temp files are context for the storage map,
    // not cleanup targets. No extra traversal or excluded paths are retained.
    let retained_bytes = report
        .candidates
        .iter()
        .filter(|candidate| !candidate.is_link && !candidate.is_directory)
        .fold(0u64, |sum, file| sum.saturating_add(file.logical_bytes))
        .saturating_sub(preview.review_logical_bytes);
    let rows = std::mem::take(&mut preview.candidates);
    let automatic_targets = std::mem::take(&mut preview.automatic_targets);
    let eligible_bytes = preview.eligible_reclaimable_bytes;
    let target_seed = wcleaner_core::stable_hex_digest(
        automatic_targets
            .iter()
            .map(|target| format!("{target:?}"))
            .collect::<Vec<_>>()
            .join(";")
            .as_bytes(),
    );

    JunkInventory {
        rows,

        eligible_bytes,

        issue_count: report.issues.len(),

        protected_documents_excluded: preview.protected_documents_excluded,

        retained_bytes,

        truncated: report.truncated,

        automatic_targets,

        target_seed,
    }
}

fn fixture_inventory(rows: usize) -> DesktopDataLoad {
    DesktopDataLoad {
        entries: (0..rows)
            .map(|index| InstallEntry {
                stable_id: format!("fixture-{index}"),

                display_name: format!("Fixture Program {index:05}"),

                version: Some("1.0".into()),

                publisher: Some("Fixture Publisher".into()),

                install_location: Some(r"C:\Program Files\Fixture".into()),

                uninstall_command: None,

                quiet_uninstall_command: None,

                registry_key: None,

                product_id: Some(format!("{{FIXTURE-{index:05}}}")),

                owner_sid: None,

                registry_view: Some(RegistryView::X64),

                account_scope: AccountScope::Machine,

                kind: InstallKind::Exe,

                size_bytes: Some(1024),

                system_component: false,

                hidden: false,
            })
            .collect(),
        ..DesktopDataLoad::default()
    }
}

#[test]
fn secondary_inventory_merge_preserves_primary_program_snapshot() {
    let loaded = DesktopData::loaded(Box::new(fixture_inventory(2)), 1, &[], &BTreeMap::new());
    assert_eq!(loaded.entries.len(), 2);
    let merged = loaded.with_secondary(DesktopSecondaryLoad::default(), 2);
    assert_eq!(merged.revision, 2);
    assert_eq!(merged.entries.len(), 2);
}

#[test]
fn fixture_rows_have_no_live_module_data_or_uninstall_targets() {
    let data = fixture_inventory(10_000);
    assert_eq!(data.entries.len(), 10_000);
    assert!(data.entries.iter().all(|entry| entry.registry_key.is_none()
        && entry.uninstall_command.is_none()
        && entry.quiet_uninstall_command.is_none()));
    assert!(data.entries_metadata.is_empty());
    assert!(data.hunter_windows.is_empty());
    assert!(data.autoruns.is_empty());
    assert!(data.windows_apps.is_empty());
    assert!(data.privacy_rows.is_empty());
    assert!(data.junk_inventory.rows.is_empty());
    assert!(data.operation_history.is_empty());
}

fn inventory_entries() -> (Vec<InstallEntry>, Option<String>) {
    match wcleaner_windows::discover_desktop_installs() {
        Ok(entries) => (entries, None),
        Err(error) => (Vec::new(), Some(error.to_string())),
    }
}

struct TraceListContext {
    exec: Option<Rc<DesktopExec>>,
    trace_ui: Option<TraceUi>,
    armed_uninstall: Signal<Option<String>>,
}

fn bump_settings_revision(settings_ui: &SettingsUiState) {
    let next = settings_ui
        .revision
        .with_untracked(|revision| revision.wrapping_add(1));
    settings_ui.revision.set(next);
}

fn localized_theme_label(theme: wcleaner_core::settings::Theme, language: &str) -> String {
    let key = match theme {
        wcleaner_core::settings::Theme::Light => "theme.light",
        wcleaner_core::settings::Theme::Dark => "theme.dark",
        wcleaner_core::settings::Theme::HighContrast => "theme.high-contrast",
        wcleaner_core::settings::Theme::System => "theme.system",
    };
    tr(language, key)
}

fn localized_font_family_label(
    family: wcleaner_core::settings::UiFontFamily,
    language: &str,
) -> String {
    use wcleaner_core::settings::UiFontFamily;
    let key = match family {
        UiFontFamily::System => "font.system",
        UiFontFamily::Serif => "font.serif",
        UiFontFamily::Monospace => "font.monospace",
        UiFontFamily::SegoeUi => "font.segoe-ui",
        UiFontFamily::Georgia => "font.georgia",
        UiFontFamily::Consolas => "font.consolas",
    };
    tr(language, key)
}

fn localized_module_label(module_id: &str, language: &str) -> String {
    let key = match module_id {
        "home" => return precision::phrase(language, "Home", "Start").to_owned(),
        "programs" => "nav.programs",
        "hunter" => "nav.hunter",
        "autoruns" => "nav.autoruns",
        "windows-apps" => "nav.windows-apps",
        "browser-extensions" => "nav.browser-extensions",
        "browser-cleaner" => "nav.browser-cleaner",
        "junk-files" => "nav.junk-files",
        "backups" => "nav.backups",
        "trace-logs" => "nav.trace-logs",
        "windows-tools" => "nav.windows-tools",
        "history" => "nav.operation-history",
        _ => return module_id.to_string(),
    };
    tr(language, key)
}

fn spawn_settings_export_dialog(
    settings_ui: SettingsUiState,
    status: Signal<String>,
    language: String,
) {
    let dialogs = settings_ui.dialogs.clone();
    settings_ui.tasks.spawn(async move {
        let options = zgx_desktop::FileDialogOptions::new(tr(&language, "settings.export"))
            .file_name("wcleaner-settings.json")
            .filter(zgx_desktop::FileFilter::new(
                tr(&language, "settings.file-type"),
                ["json"],
            ));
        match dialogs.save_file(options).await {
            Ok(Some(path)) => {
                let result = wcleaner_core::settings::serialize_settings(
                    &wcleaner_core::settings::load_settings(),
                )
                .and_then(|document| {
                    std::fs::write(&path, document).map_err(|error| error.to_string())
                });
                match result {
                    Ok(()) => {
                        status.set(wcleaner_core::resources::trf(
                            &language,
                            "settings.exported",
                            &[&path.display().to_string()],
                        ));
                    }
                    Err(error) => {
                        status.set(wcleaner_core::resources::trf(
                            &language,
                            "settings.export-error",
                            &[&error],
                        ));
                    }
                }
            }
            Ok(None) => {}
            Err(error) => {
                status.set(wcleaner_core::resources::trf(
                    &language,
                    "settings.dialog-unavailable",
                    &[&error.to_string()],
                ));
            }
        }
    });
}

fn spawn_settings_import_dialog(
    settings_ui: SettingsUiState,
    status: Signal<String>,
    theme_signal: Signal<wcleaner_core::settings::Theme>,
    font_family_signal: Signal<wcleaner_core::settings::UiFontFamily>,
    language: String,
) {
    let dialogs = settings_ui.dialogs.clone();
    let revision_ui = settings_ui.clone();
    settings_ui.tasks.spawn(async move {
        let options = zgx_desktop::FileDialogOptions::new(tr(&language, "settings.import")).filter(
            zgx_desktop::FileFilter::new(tr(&language, "settings.file-type"), ["json"]),
        );
        match dialogs.open_file(options).await {
            Ok(Some(path)) => {
                let result = std::fs::read_to_string(&path)
                    .map_err(|error| error.to_string())
                    .and_then(|document| wcleaner_core::settings::parse_settings(&document))
                    .and_then(|settings| {
                        wcleaner_core::settings::save_settings(&settings).map(|()| settings)
                    });
                match result {
                    Ok(settings) => {
                        // Motion, theme, accent and font family can apply safely
                        // in-process; the rest remain honestly labelled as
                        // next-launch preferences.
                        revision_ui.runtime.batch(|| {
                            theme_signal.set(settings.theme);
                            revision_ui.accent.set(settings.accent_color);
                            revision_ui.surface.set((&settings).into());
                            revision_ui.reduce_motion.set(settings.reduce_motion);
                            font_family_signal.set(settings.font_family);
                            bump_settings_revision(&revision_ui);
                            status.set(wcleaner_core::resources::tr(
                                &settings.language,
                                "settings.import-success",
                            ));
                        });
                    }
                    Err(error) => {
                        status.set(wcleaner_core::resources::trf(
                            &language,
                            "settings.import-refused",
                            &[&error],
                        ));
                    }
                }
            }
            Ok(None) => {}
            Err(error) => {
                status.set(wcleaner_core::resources::trf(
                    &language,
                    "settings.dialog-unavailable",
                    &[&error.to_string()],
                ));
            }
        }
    });
}

/// Independent review and product-update panels hosted inside Settings.
struct SettingsPanels {
    diagnostics: View,
    updates: View,
}

/// Index module ids whose topics are relevant to each desktop module. The
/// help index tags topics by task area rather than shell module, so one
/// shell module often draws on several task areas.
fn module_help_ids(module: &DesktopModule) -> &'static [&'static str] {
    match module {
        DesktopModule::Home => &["programs", "junk"],
        DesktopModule::Programs => &["programs", "uninstaller", "leftovers"],
        DesktopModule::Hunter => &["hunter"],
        DesktopModule::WindowsApps => &["windows-apps"],
        DesktopModule::OperationHistory => &["history"],
        DesktopModule::BrowserExtensions => &["browser"],
        DesktopModule::BrowserCleaner => &["browser", "privacy"],
        DesktopModule::Backups => &["backup-manager", "recovery"],
        DesktopModule::JunkFiles => &["junk", "erasure"],
        DesktopModule::Tools => &["windows-tools"],
        DesktopModule::Autoruns => &["startup"],
        DesktopModule::TraceLogs => &["traced-programs"],
        DesktopModule::Settings => &["support", "cli"],
    }
}

/// Project the newest valid signed-check cache into a startup update prompt.
/// This is deliberately display-only: even a correctly shaped local cache is
/// never a download or install decision, and it is hidden when the operator
/// disables checks or changes any trust pin it was produced with.
fn startup_available_update_version() -> Option<String> {
    let settings = wcleaner_core::settings::load_settings();
    if !settings.update_checks_enabled
        || settings.update_manifest_url.is_empty()
        || settings.update_signer_thumbprint.is_empty()
        || settings.update_key_id.is_empty()
        || settings.update_verifying_key.is_empty()
    {
        return None;
    }
    let cache = wcleaner_core::update::load_update_check_cache()?;
    // The cache is a point-in-time result for the exact binary that performed
    // the check. After an upgrade, downgrade, or rollback it must never tell
    // the operator that the already-running version is still newly available.
    if cache.current_version != env!("CARGO_PKG_VERSION")
        || cache.outcome != wcleaner_core::update::UpdateCheckCacheOutcome::UpdateAvailable
        || !cache.matches_pins(
            &settings.update_manifest_url,
            &settings.update_signer_thumbprint,
            &settings.update_key_id,
            &settings.update_verifying_key,
        )
    {
        return None;
    }
    let now = std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .map(|duration| duration.as_secs())
        .unwrap_or(0);
    // A scheduled check is daily. Keep an interrupted/offline machine's last
    // result visible for a bounded week, but do not present indefinitely stale
    // or clock-skewed state as current update knowledge.
    if cache.checked_epoch_seconds > now.saturating_add(3_600)
        || now.saturating_sub(cache.checked_epoch_seconds) > 7 * 24 * 3_600
    {
        return None;
    }
    cache.version
}

/// Match an inventory entry against the locally cached signed catalog.
/// Purely offline; honest reporting when no signed cache exists.
fn match_catalog_entry(entry: &InstallEntry) -> String {
    let trust_path = std::env::var_os("LOCALAPPDATA")
        .map(std::path::PathBuf::from)
        .unwrap_or_else(std::env::temp_dir)
        .join("WCleaner")
        .join("catalog-trusted-keys.json");
    let keys = match wcleaner_catalog::load_trusted_key_store(&trust_path) {
        Ok(keys) => keys,
        Err(_) => {
            return wcleaner_core::resources::tr(
                &wcleaner_core::settings::load_settings().language,
                "status.catalog-no-keys",
            );
        }
    };
    let cache_root = std::env::var_os("LOCALAPPDATA")
        .map(std::path::PathBuf::from)
        .unwrap_or_else(std::env::temp_dir)
        .join("WCleaner")
        .join("CatalogCache");
    let cache = wcleaner_catalog::CatalogCache::new(cache_root);
    let now = std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .map(|d| d.as_secs())
        .unwrap_or(0);
    let cached = match cache.load_last_known_good(&keys, now) {
        Ok(cached) => cached,
        Err(_) => {
            return wcleaner_core::resources::tr(
                &wcleaner_core::settings::load_settings().language,
                "status.catalog-no-cache",
            );
        }
    };
    let matcher = wcleaner_catalog_matching::CatalogMatcher::from_owned_cached(cached);
    let query = wcleaner_catalog_matching::InstalledProgramQuery {
        product_id: None,
        display_name: entry.display_name.clone(),
        version: entry.version.clone(),
        locale: None,
        architecture: None,
    };
    let report = matcher.match_program(&query);
    use wcleaner_catalog_matching::{CatalogMatchOutcome, MatchRecommendation};
    let outcome = match &report.outcome {
        CatalogMatchOutcome::Exact { .. } => "exact catalog match found".to_string(),
        CatalogMatchOutcome::Ambiguous { candidates } => {
            format!("{} candidate(s) need review", candidates.len())
        }
        CatalogMatchOutcome::Mismatched { candidates } => {
            format!("{} mismatched candidate(s)", candidates.len())
        }
        CatalogMatchOutcome::Revoked { .. } => "matching catalog record is revoked".to_string(),
        CatalogMatchOutcome::NoMatch { .. } => "no catalog match".to_string(),
    };
    let recommendation = match report.recommendation {
        MatchRecommendation::UseCatalogTrace => "catalog trace usable",
        MatchRecommendation::ReviewCatalogCandidates => "review candidates",
        MatchRecommendation::ReviewMismatchedRecords => "review mismatches",
        MatchRecommendation::DoNotReplayRevokedRecord => "do not replay revoked record",
        MatchRecommendation::FallbackToLocalTraceOrForcedReview => {
            "fall back to local trace or forced review"
        }
    };
    format!(
        "Catalog: {} for '{}' ({})",
        outcome, entry.display_name, recommendation
    )
}

#[derive(Clone)]

struct BrowserPrivacyRow {
    browser: String,

    profile_id: String,

    category: &'static str,

    path: String,

    entries: usize,

    reclaimable_bytes: u64,

    browser_running: bool,
}

#[derive(Clone)]

struct BackupRow {
    /// Where this backup is, so that a restore reads the same folder.
    vault: std::path::PathBuf,

    kind: &'static str,

    backup_id: String,

    operation_id: String,

    source: String,

    detail: String,

    verification: String,

    created_epoch_seconds: u64,
}

/// Backups made without admin rights are in the user's own vault, the others
/// in the protected one, which Windows may not let this process read. With
/// admin rights, only the protected vault can be trusted.
fn backup_vaults() -> Vec<std::path::PathBuf> {
    if let Some(vault) = std::env::var_os("WCLEANER_BACKUP_VAULT") {
        return vec![vault.into()];
    }
    let mut vaults = vec![wcleaner_windows::machine_backup_vault()];
    if wcleaner_windows::current_process_is_elevated() == Some(false) {
        vaults.extend(wcleaner_windows::user_backup_vault());
    }
    vaults
}

fn load_backup_rows() -> Vec<BackupRow> {
    let mut rows = backup_vaults()
        .iter()
        .flat_map(|vault| load_vault_rows(vault))
        .collect::<Vec<_>>();
    rows.sort_by_key(|row| std::cmp::Reverse(row.created_epoch_seconds));
    rows
}

fn load_vault_rows(vault: &std::path::Path) -> Vec<BackupRow> {
    let mut rows = Vec::new();

    if let Ok(catalog) = wcleaner_backup::list_file_backups_unverified(vault) {
        rows.extend(catalog.backups.into_iter().map(|backup| {
            // Verification hashes the full backup payload, so it cannot run
            // inside the startup inventory load: a large vault would block the
            // entire desktop inventory for minutes. Restore paths re-verify
            // on demand before any mutation, which is also fresher evidence.
            let verification = "deferred".to_string();

            BackupRow {
                vault: vault.to_path_buf(),

                kind: "file",

                backup_id: backup.backup_id,

                operation_id: backup.operation_id,

                detail: format!("{} entries", backup.entries.len()),

                verification,

                source: backup.original_path,

                created_epoch_seconds: backup.created_epoch_seconds,
            }
        }));

        rows.extend(
            catalog
                .corrupt_backup_ids
                .into_iter()
                .map(|backup_id| BackupRow {
                    vault: vault.to_path_buf(),

                    kind: "file",

                    detail: "corrupt backup".into(),

                    backup_id,

                    operation_id: "unknown".into(),

                    verification: "corrupt catalog entry".into(),

                    source: "unavailable".into(),

                    created_epoch_seconds: 0,
                }),
        );
    }

    if let Ok(catalog) = wcleaner_backup::registry::list_registry_backups_unverified(vault) {
        rows.extend(catalog.backups.into_iter().map(|backup| {
            let verification = "deferred".to_string();

            BackupRow {
                vault: vault.to_path_buf(),

                kind: "registry",

                backup_id: backup.backup_id,

                operation_id: backup.operation_id,

                detail: format!("{:?} · hash {}", backup.view, &backup.snapshot_sha256[..8]),

                verification,

                source: backup.key_path,

                created_epoch_seconds: backup.created_epoch_seconds,
            }
        }));

        rows.extend(
            catalog
                .corrupt_backup_ids
                .into_iter()
                .map(|backup_id| BackupRow {
                    vault: vault.to_path_buf(),

                    kind: "registry",

                    detail: "corrupt backup".into(),

                    backup_id,

                    operation_id: "unknown".into(),

                    verification: "corrupt catalog entry".into(),

                    source: "unavailable".into(),

                    created_epoch_seconds: 0,
                }),
        );
    }

    rows
}

// A process start has no inventory refresh phase. Keep its outcome visible
// and release the busy signal even when the worker or queue fails.
fn spawn_tool_launch(
    exec: &DesktopExec,
    in_progress: String,
    operation: impl FnOnce() -> Result<String, String> + Send + 'static,
) {
    if exec.running.with_untracked(|running| *running) {
        return;
    }
    let job = match exec.pool.spawn(operation) {
        Ok(job) => job,
        Err(error) => {
            exec.status.set(wcleaner_core::resources::trf(
                &wcleaner_core::settings::load_settings().language,
                "status.windows-tool-queue-error",
                &[&error.to_string()],
            ));
            return;
        }
    };
    exec.running.set(true);
    exec.status.set(in_progress);
    let status = exec.status.clone();
    let running = exec.running.clone();
    exec.tasks.spawn(async move {
        let message = match job.await {
            Ok(Ok(message) | Err(message)) => message,
            Err(error) => format!("Windows tool launch failed: {error}"),
        };
        running.set(false);
        status.set(message);
    });
}

fn load_operation_history_from_path(
    path: &std::path::Path,
) -> (
    Vec<wcleaner_storage::OperationHistoryRecord>,
    Option<String>,
) {
    if !path.is_file() {
        return (Vec::new(), None);
    }
    match wcleaner_storage::ReadOnlyStore::open_existing(path)
        .and_then(|store| store.operation_history(200))
    {
        Ok(history) => (history, None),
        Err(error) => (Vec::new(), Some(error.to_string())),
    }
}

fn load_operation_history() -> (
    Vec<wcleaner_storage::OperationHistoryRecord>,
    Option<String>,
) {
    let Some(base) = std::env::var_os("LOCALAPPDATA") else {
        return (Vec::new(), Some("LOCALAPPDATA is unavailable".into()));
    };
    let path = std::path::PathBuf::from(base)
        .join("WCleaner")
        .join("history.db");
    load_operation_history_from_path(&path)
}

/// Localize a journaled operation/item state when it is a known terminal or
/// progress state; unknown future states pass through unchanged rather than
/// being hidden.
fn localized_state(language: &str, state: &str) -> String {
    let key = match state {
        "completed" => Some("history.state-completed"),
        "failed" => Some("history.state-failed"),
        "cancelled" => Some("history.state-cancelled"),
        "running" => Some("history.state-running"),
        "interrupted" => Some("history.state-interrupted"),
        "pending" => Some("history.state-pending"),
        "skipped" => Some("history.state-skipped"),
        _ => None,
    };
    match key {
        Some(key) => tr(language, key),
        None => state.to_string(),
    }
}

#[cfg(test)]
fn temporary_history_database(label: &str) -> std::path::PathBuf {
    let mut path = std::env::temp_dir();
    path.push(format!(
        "wcleaner-desktop-{label}-{}-{}.db",
        std::process::id(),
        std::time::SystemTime::now()
            .duration_since(std::time::UNIX_EPOCH)
            .unwrap_or_default()
            .as_nanos()
    ));
    path
}

#[cfg(test)]
fn remove_temporary_history_database(path: &std::path::Path) {
    let _ = std::fs::remove_file(path);
    let _ = std::fs::remove_file(path.with_extension("db-wal"));
    let _ = std::fs::remove_file(path.with_extension("db-shm"));
}

#[test]
fn operation_history_distinguishes_missing_from_corrupt_and_valid() {
    let missing = temporary_history_database("history-missing");
    let (history, error) = load_operation_history_from_path(&missing);
    assert!(history.is_empty());
    assert!(error.is_none());

    let corrupt = temporary_history_database("history-corrupt");
    std::fs::write(&corrupt, b"not a sqlite database").unwrap();
    let (history, error) = load_operation_history_from_path(&corrupt);
    assert!(history.is_empty());
    assert!(
        error.is_some(),
        "a corrupt journal must not be presented as an empty history"
    );
    remove_temporary_history_database(&corrupt);

    let valid = temporary_history_database("history-valid");
    let store = wcleaner_storage::Store::open(&valid).unwrap();
    drop(store);
    let (history, error) = load_operation_history_from_path(&valid);
    assert!(history.is_empty());
    assert!(error.is_none());
    remove_temporary_history_database(&valid);
}

#[test]
fn forced_removal_progress_finds_older_operation_with_one_snapshot() {
    let path = temporary_history_database("progress");
    let mut store = wcleaner_storage::Store::open(&path).unwrap();
    let plan = |id: &str, created: u64| wcleaner_core::OperationPlan {
        id: id.to_owned(),
        module: wcleaner_core::Module::ForcedRemoval,
        account_scope: wcleaner_core::AccountScope::CurrentUser,
        scan_intensity: Some(wcleaner_core::ScanIntensity::Safe),
        targets: vec![wcleaner_core::CleanupTarget::File {
            path: r"C:\Program Files\Fixture\file.dll".into(),
        }],
        requested_by_sid: "S-1-5-user".into(),
        created_epoch_seconds: created,
    };
    let older = plan("op-older", 1);
    store
        .record_operation(&older, wcleaner_storage::OperationState::Running, 1)
        .unwrap();
    store
        .record_item_checkpoint(
            "op-older",
            &older.targets[0],
            wcleaner_storage::OperationItemState::Completed,
            &serde_json::json!({ "done": true }),
            2,
        )
        .unwrap();
    for index in 0..12u64 {
        let newer = plan(&format!("op-newer-{index}"), 10 + index);
        store
            .record_operation(
                &newer,
                wcleaner_storage::OperationState::Completed,
                10 + index,
            )
            .unwrap();
    }
    drop(store);

    let readonly = wcleaner_storage::ReadOnlyStore::open_existing(&path).unwrap();
    for _ in 0..20 {
        assert_eq!(
            forced_removal_progress_with_store(&readonly, "op-older"),
            Some((1, 1)),
            "progress must use the exact operation id even when newer operations exist"
        );
    }
    assert_eq!(
        forced_removal_progress_with_store(&readonly, "op-missing"),
        None
    );
    drop(readonly);
    remove_temporary_history_database(&path);
}
