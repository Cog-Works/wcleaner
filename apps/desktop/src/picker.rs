//! The floating application picker: a small always-on-top window carrying a
//! crosshair. Pressing the crosshair starts a drag; releasing over a window,
//! a desktop shortcut or a tray icon resolves it to its process or installed
//! product through the hunter identity rules — executable/resolved-target
//! path matching only, never titles or labels. Files dropped onto the picker
//! resolve through the same filesystem-target rules. Escape closes the
//! picker at any time.
//!
//! Actions (open location, confirmed close, confirmed uninstall) are shared
//! by the buttons and the keyboard accelerators L/C/U. Close and uninstall
//! are two-step confirmed actions; close runs through the typed journaled
//! process-termination contract (identity and termination share one handle,
//! the creation filetime must match exactly), and uninstall runs the same
//! journaled, approval-stamped engine path as the programs module — never a
//! bare CLI shell-out without an approval context. Close and process details
//! exist only for live process targets (windows and tray icons); shortcut
//! and dropped-file targets carry no process identity.

use super::precision::space;
use std::time::Duration;

use zgx::compose::prelude::*;

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
enum PickerExecutionKind {
    Close,
    ForcedRemoval,
    VendorUninstall,
}

#[derive(Clone, Debug, PartialEq)]
enum PickerState {
    Idle,
    Dragging,
    Resolved {
        target_kind: wcleaner_windows::HunterTargetKind,
        title: String,
        /// The identity evidence path: the process executable for window and
        /// tray targets, the resolved filesystem target for shortcut and
        /// dropped-file targets. `None` only for protected/elevated process
        /// targets whose path cannot be queried — never a guess.
        target_path: Option<String>,
        /// For filesystem targets, the pointed-at or dropped source (the
        /// `.lnk` or file as written); display evidence only.
        source_path: Option<String>,
        matched: Option<String>,
        ambiguous: bool,
        /// Every competing inventory display name, deepest-first. Ambiguity
        /// must be visible in the picker itself, not only in validation logs.
        candidates: Vec<String>,
        stable_id: Option<String>,
        install_location: Option<String>,
        /// Live process identity, present only for window and tray targets.
        process_id: Option<u32>,
        creation_filetime: Option<u64>,
    },
    /// A close request was armed: the next invocation confirms it. Carries
    /// the exact identity being closed — executable path and creation
    /// filetime — so a recycled pid can never be terminated by mistake.
    CloseArmed {
        process_id: u32,
        process_path: String,
        creation_filetime: u64,
        label: String,
    },
    /// An uninstall request was armed: the next invocation confirms it and
    /// runs the journaled vendor uninstall pipeline in-process.
    UninstallArmed {
        stable_id: String,
        label: String,
        /// Set after the warning that this uninstaller has no signature.
        unsigned_sha256: Option<String>,
    },
    /// A forced removal was armed after the read-only remnant scan: the
    /// next invocation confirms and executes through the journaled engine.
    ForcedArmed {
        stable_id: String,
        label: String,
        remnant_summary: String,
        target_fingerprint: String,
    },
    /// A forced-removal scan is running on a background thread: the UI
    /// stays responsive, and a second F cancels it without any mutation.
    Scanning {
        label: String,
    },
    /// The confirmed journaled execution is running off the UI thread.
    Executing {
        label: String,
        kind: PickerExecutionKind,
    },
    /// Cancellation was requested mid-execution: the engine stops at the
    /// next item boundary — never mid-mutation — and the journal records
    /// the partial outcome honestly.
    Cancelling {
        label: String,
    },
    ActionOutcome {
        text: String,
    },
    Unresolved {
        reason: String,
    },
}

pub fn picker_component(window: zgx_desktop::WindowHandle) -> View {
    component(move |cx| picker_view(cx, window))
}

fn picker_view(cx: &mut zgx::compose::Context, window: zgx_desktop::WindowHandle) -> View {
    let runtime = cx.runtime();
    let state = runtime.signal(PickerState::Idle);
    let language: std::rc::Rc<str> = wcleaner_core::settings::load_settings().language.into();
    let picker_tasks = cx.tasks();
    let scan_cancel: ScanCancel = std::rc::Rc::new(std::cell::RefCell::new(None));

    // Drag tracking: once the crosshair press begins, poll the physical
    // cursor until the button releases — the drag crosses windows the picker
    // does not own, so capture-based delivery cannot follow it. On release,
    // resolution runs on a worker thread: tray and shortcut correlation uses
    // cross-process shell queries that may block briefly, and the picker UI
    // must never freeze. The drag generation discards stale outcomes when
    // the user presses again before a slow resolution returns.
    let drag_generation = std::rc::Rc::new(std::cell::Cell::new(0u64));
    {
        let state = state.clone();
        let drag_generation = drag_generation.clone();
        cx.tasks().spawn(async move {
            loop {
                while !matches!(state.with_untracked(Clone::clone), PickerState::Dragging) {
                    zgx::timer::sleep(Duration::from_millis(50)).await;
                }
                // The press on the crosshair may already be down or land a beat
                // later (event ordering vs the poll); either way, only a real
                // held button starts tracking — a click without hold disarms
                // again after a beat, so plain clicks on actions never wedge
                // the tracker waiting for a press that already ended.
                let mut waited = 0u32;
                loop {
                    let (_, _, held) = wcleaner_windows::cursor_position_and_button();
                    if held {
                        break;
                    }
                    if !matches!(state.with_untracked(Clone::clone), PickerState::Dragging) {
                        break;
                    }
                    waited += 20;
                    if waited >= 600 {
                        state.set(PickerState::Idle);
                        break;
                    }
                    zgx::timer::sleep(Duration::from_millis(20)).await;
                }
                if !matches!(state.with_untracked(Clone::clone), PickerState::Dragging) {
                    continue;
                }
                loop {
                    let (x, y, held) = wcleaner_windows::cursor_position_and_button();
                    if !held {
                        let generation = drag_generation.get();
                        let outcome: std::sync::Arc<std::sync::Mutex<Option<PickerState>>> =
                            std::sync::Arc::new(std::sync::Mutex::new(None));
                        let outcome_worker = outcome.clone();
                        std::thread::spawn(move || {
                            let entries =
                                wcleaner_windows::discover_desktop_installs().unwrap_or_default();
                            // Windows, desktop shortcuts and tray icons all
                            // resolve through the one dispatcher; the picker's
                            // own process is excluded inside it because zgx
                            // does not expose the picker's native handles.
                            let target = wcleaner_windows::resolve_hunter_target_at_point(
                                x,
                                y,
                                std::process::id(),
                                &entries,
                            );
                            *outcome_worker.lock().unwrap() =
                                Some(apply_hunter_resolution(target, Some((x, y))));
                        });
                        loop {
                            zgx::timer::sleep(Duration::from_millis(30)).await;
                            if drag_generation.get() != generation {
                                // A newer press superseded this release; the
                                // stale outcome is discarded whenever the
                                // worker finishes.
                                break;
                            }
                            let resolved = outcome.lock().unwrap().clone();
                            if let Some(resolved) = resolved {
                                state.set(resolved);
                                break;
                            }
                        }
                        break;
                    }
                    zgx::timer::sleep(Duration::from_millis(30)).await;
                }
            }
        });
    }

    let status_text = {
        let state = state.clone();
        let language_outer = language.clone();
        move || {
            let language = language_outer.clone();
            match state.get() {
                PickerState::Idle => wcleaner_core::resources::tr(&language, "picker.idle-hint"),
                PickerState::Dragging => {
                    wcleaner_core::resources::tr(&language, "picker.status-dragging")
                }
                PickerState::Resolved {
                    target_kind,
                    title,
                    target_path,
                    matched,
                    ambiguous,
                    candidates,
                    ..
                } => {
                    let kind_key = match target_kind {
                        wcleaner_windows::HunterTargetKind::Window => "picker.kind-window",
                        wcleaner_windows::HunterTargetKind::DesktopShortcut => {
                            "picker.kind-shortcut"
                        }
                        wcleaner_windows::HunterTargetKind::TrayIcon => "picker.kind-tray",
                        wcleaner_windows::HunterTargetKind::DroppedFile => "picker.kind-file",
                    };
                    let kind = wcleaner_core::resources::tr(language.as_ref(), kind_key);
                    let title = format!("{kind}: {title}");
                    let path = target_path.unwrap_or_else(|| {
                        wcleaner_core::resources::tr(language.as_ref(), "picker.path-unknown")
                    });
                    match matched {
                        Some(_) if ambiguous => wcleaner_core::resources::trf(
                            &language,
                            "picker.matches-ambiguous",
                            &[&title, &path, &candidates.join(", ")],
                        ),
                        Some(name) => wcleaner_core::resources::trf(
                            &language,
                            "picker.matches",
                            &[&title, &path, &name],
                        ),
                        None => wcleaner_core::resources::trf(
                            &language,
                            "picker.no-match",
                            &[&title, &path],
                        ),
                    }
                }
                PickerState::CloseArmed { label, .. } => {
                    wcleaner_core::resources::trf(&language, "picker.confirm-close", &[&label])
                }
                PickerState::UninstallArmed {
                    label,
                    unsigned_sha256,
                    ..
                } => wcleaner_core::resources::trf(
                    &language,
                    if unsigned_sha256.is_some() {
                        "picker.confirm-unsigned-uninstall"
                    } else {
                        "picker.confirm-uninstall"
                    },
                    &[&label],
                ),
                PickerState::ForcedArmed {
                    label,
                    remnant_summary,
                    ..
                } => wcleaner_core::resources::trf(
                    &language,
                    "picker.confirm-forced",
                    &[&label, &remnant_summary],
                ),
                PickerState::Scanning { label } => {
                    wcleaner_core::resources::trf(&language, "picker.scanning", &[&label])
                }
                PickerState::Executing { label, .. } => {
                    wcleaner_core::resources::trf(&language, "picker.executing", &[&label])
                }
                PickerState::Cancelling { label } => {
                    wcleaner_core::resources::trf(&language, "picker.cancelling", &[&label])
                }
                PickerState::ActionOutcome { text } => text,
                PickerState::Unresolved { reason } => {
                    wcleaner_core::resources::trf(&language, "picker.unresolved", &[&reason])
                }
            }
        }
    };

    let state_for_press = state.clone();
    let tasks_for_keys = picker_tasks.clone();
    let cancel_for_keys = scan_cancel.clone();
    let generation_for_press = drag_generation.clone();
    let window_for_keys = window.clone();
    column()
        .gap(space::GROUP)
        .p(space::PANEL)
        // Keys with nothing focused must still reach the picker: it is a
        // small tool window whose descendants may hold no focus at all.
        .takes_unfocused_keys()
        .on_event(move |cx| {
            if cx.phase == zgx::input::EventPhase::Capture {
                return;
            }
            if matches!(cx.event, zgx::input::InputEvent::PointerDown { .. }) {
                generation_for_press.set(generation_for_press.get() + 1);
                if let Some(flag) = cancel_for_keys.borrow().as_ref() {
                    flag.store(true, std::sync::atomic::Ordering::Release);
                }
                state_for_press.set(PickerState::Dragging);
            }
            // Escape closes the picker: handled directly rather than through a
            // keymap because key sequences resolve along the focus path, and
            // this small tool window may hold no focused descendant at all.
            if let zgx::input::InputEvent::KeyDown {
                key: zgx::input::Key::Escape,
                ..
            } = cx.event
            {
                // Close through the window lifecycle rather than exiting the
                // process in place: tray-return cleanup and other on_closed
                // ownership must run even when Escape is the exit path.
                window_for_keys.close();
            }
            // Files dropped onto the picker resolve through the same
            // filesystem-target rules as desktop shortcuts. zgx delivers one
            // atomic FilesDrop batch per native drop on Windows (the per-file
            // FileDrop events are not handled here, so a multi-file drop is
            // one decision, never a sequence of overwritten resolutions).
            // Several files at once are an honest unresolved state: picking
            // one of them would be a guess.
            if let zgx::input::InputEvent::FilesDrop { paths, .. } = &cx.event {
                if paths.len() == 1 {
                    // Shortcut parsing, shell inventory discovery and path
                    // resolution may block briefly, so even a single file drop
                    // is resolved off the UI thread. The shared drag
                    // generation discards a stale outcome if the user starts
                    // another drag/drop first.
                    generation_for_press.set(generation_for_press.get() + 1);
                    let generation = generation_for_press.get();
                    let generation_cell = generation_for_press.clone();
                    let source = paths[0].to_string_lossy().into_owned();
                    let outcome: std::sync::Arc<std::sync::Mutex<Option<PickerState>>> =
                        std::sync::Arc::new(std::sync::Mutex::new(None));
                    let outcome_worker = outcome.clone();
                    std::thread::spawn(move || {
                        let entries =
                            wcleaner_windows::discover_desktop_installs().unwrap_or_default();
                        let target = match wcleaner_windows::resolve_hunter_path_target(
                            &source,
                            wcleaner_windows::HunterTargetKind::DroppedFile,
                            &entries,
                        ) {
                            Ok(identity) => wcleaner_windows::HunterPointTarget::Path(identity),
                            Err(reason) => {
                                wcleaner_windows::HunterPointTarget::Unresolved { reason }
                            }
                        };
                        *outcome_worker.lock().unwrap() =
                            Some(apply_hunter_resolution(target, None));
                    });
                    let state_for_drop = state_for_press.clone();
                    tasks_for_keys.spawn(async move {
                        loop {
                            zgx::timer::sleep(Duration::from_millis(30)).await;
                            if generation_cell.get() != generation {
                                return;
                            }
                            let resolved = outcome.lock().unwrap().clone();
                            if let Some(resolved) = resolved {
                                state_for_drop.set(resolved);
                                return;
                            }
                        }
                    });
                } else {
                    let reason = format!(
                        "{} files dropped at once — drop exactly one file or shortcut",
                        paths.len()
                    );
                    append_picker_log(serde_json::json!({
                        "resolution": "unresolved",
                        "reason": reason,
                        "title": Option::<String>::None,
                        "target_kind": Option::<wcleaner_windows::HunterTargetKind>::None,
                        "matched": Option::<String>::None,
                        "ambiguous": false,
                        "dropped_files": paths.len(),
                    }));
                    state_for_press.set(PickerState::Unresolved { reason });
                }
            }
            if let zgx::input::InputEvent::KeyDown {
                key: zgx::input::Key::Character(text),
                ..
            } = &cx.event
            {
                let action = match text.as_str() {
                    "l" | "L" => Some("open"),
                    "c" | "C" => Some("close"),
                    "u" | "U" => Some("uninstall"),
                    "d" | "D" => Some("details"),
                    "s" | "S" => Some("search"),
                    "a" | "A" => Some("autoruns"),
                    "f" | "F" => Some("forced"),
                    _ => None,
                };
                if let Some(action) = action {
                    perform_action(&state_for_press, action, &tasks_for_keys, &cancel_for_keys);
                }
            }
        })
        .child(text(wcleaner_core::resources::tr(&language, "picker.title")).text_size(15.))
        .child(button().w(84.).h(40.).child(
            text(wcleaner_core::resources::tr(&language, "picker.drag-hint")).text_size(13.),
        ))
        .child(text_signal(status_text).text_size(11.))
        .child(
            row()
                .gap(space::RELATED)
                .child({
                    let state = state.clone();
                    let tasks = picker_tasks.clone();
                    let cancel = scan_cancel.clone();
                    action_button(
                        &wcleaner_core::resources::tr(&language, "picker.open-location"),
                        move || perform_action(&state, "open", &tasks, &cancel),
                    )
                })
                .child({
                    let state = state.clone();
                    let tasks = picker_tasks.clone();
                    let cancel = scan_cancel.clone();
                    action_button(
                        &wcleaner_core::resources::tr(&language, "picker.close-app"),
                        move || perform_action(&state, "close", &tasks, &cancel),
                    )
                })
                .child({
                    let state = state.clone();
                    let tasks = picker_tasks.clone();
                    let cancel = scan_cancel.clone();
                    action_button(
                        &wcleaner_core::resources::tr(&language, "picker.uninstall"),
                        move || perform_action(&state, "uninstall", &tasks, &cancel),
                    )
                })
                .child({
                    let state = state.clone();
                    let tasks = picker_tasks.clone();
                    let cancel = scan_cancel.clone();
                    action_button(
                        &wcleaner_core::resources::tr(&language, "picker.details"),
                        move || perform_action(&state, "details", &tasks, &cancel),
                    )
                })
                .child({
                    let state = state.clone();
                    let tasks = picker_tasks.clone();
                    let cancel = scan_cancel.clone();
                    action_button(
                        &wcleaner_core::resources::tr(&language, "picker.search"),
                        move || perform_action(&state, "search", &tasks, &cancel),
                    )
                })
                .child({
                    let state = state.clone();
                    let tasks = picker_tasks.clone();
                    let cancel = scan_cancel.clone();
                    action_button(
                        &wcleaner_core::resources::tr(&language, "picker.forced-scan"),
                        move || perform_action(&state, "forced", &tasks, &cancel),
                    )
                }),
        )
}

/// Validation hook: when WCPICKER_LOG names a file, every resolution and
/// action appends one JSON line so harnesses can assert the identity outcome
/// rather than mere survival.
pub(crate) fn append_picker_log(line: serde_json::Value) {
    if let Ok(log) = std::env::var("WCPICKER_LOG")
        && let Ok(mut f) = std::fs::OpenOptions::new()
            .create(true)
            .append(true)
            .open(&log)
    {
        use std::io::Write;
        let _ = writeln!(f, "{line}");
    }
}

fn log_action(event: &str, detail: &str) {
    append_picker_log(serde_json::json!({"action": event, "detail": detail}));
}

/// Convert a hunter resolution outcome into picker state, logging the full
/// identity evidence for validation harnesses. `drop` carries the physical
/// screen coordinates for crosshair releases; dropped files pass `None`
/// because their window-local points are not screen evidence.
fn apply_hunter_resolution(
    target: wcleaner_windows::HunterPointTarget,
    drop: Option<(i32, i32)>,
) -> PickerState {
    match target {
        wcleaner_windows::HunterPointTarget::Process(identity) => {
            let first = identity.install_matches.first();
            let matched = first.map(|m| m.display_name.clone());
            append_picker_log(serde_json::json!({
                "resolution": "process",
                "target_kind": identity.target_kind,
                "title": identity.title,
                "process_path": identity.process_path,
                "matched": matched,
                "ambiguous": identity.ambiguous,
                "drop": drop.map(|(x, y)| [x, y]),
            }));
            PickerState::Resolved {
                target_kind: identity.target_kind,
                title: identity.title,
                target_path: identity.process_path.clone(),
                source_path: None,
                matched,
                ambiguous: identity.ambiguous,
                candidates: identity
                    .install_matches
                    .iter()
                    .map(|m| m.display_name.clone())
                    .collect(),
                // Ambiguity is evidence, never a deepest-first guess: only a
                // unique inventory candidate may bind product-scoped actions
                // (open/uninstall/forced removal). Exact live-process actions
                // such as close/details still use the process identity below.
                stable_id: if identity.ambiguous {
                    None
                } else {
                    first.map(|m| m.stable_id.clone())
                },
                install_location: if identity.ambiguous {
                    None
                } else {
                    first.map(|m| m.install_location.clone())
                },
                process_id: Some(identity.process_id),
                creation_filetime: identity.creation_filetime,
            }
        }
        wcleaner_windows::HunterPointTarget::Path(identity) => {
            let first = identity.install_matches.first();
            let matched = first.map(|m| m.display_name.clone());
            // Every candidate identity is logged deepest-first: ambiguity is
            // evidence the review can inspect, never a hidden first-match
            // guess.
            append_picker_log(serde_json::json!({
                "resolution": "path",
                "target_kind": identity.target_kind,
                "title": identity.display_label,
                "process_path": Option::<String>::None,
                "source_path": identity.source_path,
                "target_path": identity.target_path,
                "matched": matched,
                "ambiguous": identity.ambiguous,
                "resolution_state": identity.resolution_state,
                "candidates": identity
                    .install_matches
                    .iter()
                    .map(|m| {
                        serde_json::json!({
                            "stable_id": m.stable_id,
                            "display_name": m.display_name,
                            "install_location": m.install_location,
                        })
                    })
                    .collect::<Vec<_>>(),
                "drop": drop.map(|(x, y)| [x, y]),
            }));
            PickerState::Resolved {
                target_kind: identity.target_kind,
                title: identity.display_label,
                target_path: Some(identity.target_path),
                source_path: Some(identity.source_path),
                matched,
                ambiguous: identity.ambiguous,
                candidates: identity
                    .install_matches
                    .iter()
                    .map(|m| m.display_name.clone())
                    .collect(),
                // Same ambiguity boundary for filesystem targets: candidates
                // stay visible in status/log evidence, but no product-scoped
                // action receives a guessed first stable id or install root.
                stable_id: if identity.ambiguous {
                    None
                } else {
                    first.map(|m| m.stable_id.clone())
                },
                install_location: if identity.ambiguous {
                    None
                } else {
                    first.map(|m| m.install_location.clone())
                },
                process_id: None,
                creation_filetime: None,
            }
        }
        wcleaner_windows::HunterPointTarget::Unresolved { reason } => {
            append_picker_log(serde_json::json!({
                "resolution": "unresolved",
                "reason": reason,
                "title": Option::<String>::None,
                "target_kind": Option::<wcleaner_windows::HunterTargetKind>::None,
                "matched": Option::<String>::None,
                "ambiguous": false,
                "drop": drop.map(|(x, y)| [x, y]),
            }));
            PickerState::Unresolved { reason }
        }
    }
}

/// The picker actions, shared by the buttons and the keyboard accelerators
/// (L = open location, C = confirmed close, U = confirmed uninstall,
/// D = read-only process details).
/// Keyboard invocation exists because the picker is a tool window: every
/// action stays reachable even where pointer hit-testing is unreliable.
type ScanCancel =
    std::rc::Rc<std::cell::RefCell<Option<std::sync::Arc<std::sync::atomic::AtomicBool>>>>;

type SharedOutcome<T> = std::sync::Arc<std::sync::Mutex<Option<Result<T, String>>>>;

struct StopOnDrop(std::sync::Arc<std::sync::atomic::AtomicBool>);

impl Drop for StopOnDrop {
    fn drop(&mut self) {
        self.0.store(true, std::sync::atomic::Ordering::Release);
    }
}

fn perform_action(
    state: &zgx::reactive::Signal<PickerState>,
    action: &str,
    tasks: &zgx::compose::Tasks,
    scan_cancel: &ScanCancel,
) {
    let current = state.with_untracked(Clone::clone);
    match (action, current) {
        (
            action @ ("open" | "uninstall" | "forced" | "autoruns"),
            PickerState::Resolved {
                ambiguous: true,
                ref title,
                ..
            },
        ) => {
            // An ambiguous inventory correlation is never a deepest-first
            // action selection. The candidates remain visible in status/log
            // evidence, and the user receives explicit feedback instead of a
            // dead button.
            log_action(
                "ambiguous_product_action_refused",
                &format!("{action} on {title}"),
            );
            state.set(PickerState::ActionOutcome {
                text: "Ambiguous product match — no product action selected".into(),
            });
        }
        (
            "open",
            PickerState::Resolved {
                install_location: Some(loc),
                ..
            },
        ) => {
            // Stale rejection: the location must still exist on disk; a
            // removed product never opens a wrong path.
            if std::path::Path::new(&loc).is_dir() {
                let _ = std::process::Command::new("explorer").arg(&loc).spawn();
                log_action("open_location", &loc);
                state.set(PickerState::ActionOutcome {
                    text: format!("Opened {loc}"),
                });
            } else {
                log_action("open_stale_refused", &loc);
                state.set(PickerState::ActionOutcome {
                    text: format!("Stale: {loc} no longer exists"),
                });
            }
        }
        (
            "close",
            PickerState::Resolved {
                process_id: Some(process_id),
                target_path: Some(path),
                creation_filetime: Some(creation),
                ref title,
                ..
            },
        ) => {
            // First invocation arms only — the confirmed close the acceptance
            // requires is the second one.
            log_action("close_armed", &format!("pid {process_id}"));
            state.set(PickerState::CloseArmed {
                process_id,
                process_path: path,
                creation_filetime: creation,
                label: title.clone(),
            });
        }
        (
            "close",
            PickerState::CloseArmed {
                process_id,
                process_path,
                creation_filetime,
                label,
            },
        ) => {
            // The journaled, approval-stamped contract: the termination is
            // executed by the elevated worker as a typed privileged operation
            // recorded in the operation journal. Identity verification and
            // termination share one handle inside the worker, the creation
            // filetime must match exactly — a pid recycled even by the same
            // image can never pass — and critical Windows processes are
            // protected inside the contract. Worker startup/UAC can block, so
            // even this single-item operation runs off the picker UI thread.
            let outcome: SharedOutcome<String> = std::sync::Arc::new(std::sync::Mutex::new(None));
            let outcome_worker = outcome.clone();
            std::thread::spawn(move || {
                let result = crate::execute_journaled_process_termination(
                    process_id,
                    &process_path,
                    creation_filetime,
                );
                *outcome_worker.lock().unwrap() = Some(result);
            });
            let state_poll = state.clone();
            let outcome_poll = outcome.clone();
            tasks.spawn(async move {
                loop {
                    zgx::timer::sleep(Duration::from_millis(150)).await;
                    if !matches!(
                        state_poll.with_untracked(Clone::clone),
                        PickerState::Executing {
                            kind: PickerExecutionKind::Close,
                            ..
                        }
                    ) {
                        return;
                    }
                    let result = outcome_poll.lock().unwrap().clone();
                    if let Some(result) = result {
                        match result {
                            Ok(detail) => {
                                log_action(
                                    "close_confirm",
                                    &format!("pid {process_id} terminated ({detail})"),
                                );
                                state_poll.set(PickerState::ActionOutcome {
                                    text: format!("Process {process_id} terminated"),
                                });
                            }
                            Err(error) => {
                                let stale = error.contains("stale process identity")
                                    || error.contains("already exited")
                                    || error.contains("identity changed since approval");
                                log_action(
                                    if stale {
                                        "close_stale_refused"
                                    } else {
                                        "close_error"
                                    },
                                    &format!("pid {process_id}: {error}"),
                                );
                                state_poll.set(PickerState::ActionOutcome {
                                    text: if stale {
                                        format!("Refused: {error}")
                                    } else {
                                        format!("Close failed: {error}")
                                    },
                                });
                            }
                        }
                        return;
                    }
                }
            });
            log_action("close_execution_started", &format!("pid {process_id}"));
            state.set(PickerState::Executing {
                label: format!("confirmed close of {label}"),
                kind: PickerExecutionKind::Close,
            });
        }
        (
            "forced",
            PickerState::Resolved {
                stable_id: Some(id),
                install_location: Some(loc),
                ..
            },
        ) => {
            // First step: run the shared forced scan off the UI thread
            // with cancellation support — a several-thousand-entry scan
            // must never freeze the picker. Arming happens only when the
            // scan completes uncancelled.
            let cancel = std::sync::Arc::new(std::sync::atomic::AtomicBool::new(false));
            *scan_cancel.borrow_mut() = Some(cancel.clone());
            let outcome: SharedOutcome<(usize, String, Vec<String>, Option<String>)> =
                std::sync::Arc::new(std::sync::Mutex::new(None));
            let outcome_worker = outcome.clone();
            let id_worker = id.clone();
            std::thread::spawn(move || {
                let result = match wcleaner_windows::discover_desktop_installs() {
                    Err(error) => Err(format!("inventory discovery unavailable: {error}")),
                    Ok(entries) => entries
                        .iter()
                        .find(|entry| entry.stable_id == id_worker)
                        .map(|entry| {
                            let (targets, files_withheld) =
                                crate::forced_scan_targets(entry, Some(cancel.clone()));
                            if cancel.load(std::sync::atomic::Ordering::Acquire) {
                                return Err("cancelled".to_string());
                            }
                            let fingerprint =
                                wcleaner_core::cleanup_target_set_fingerprint(&targets);
                            // Concrete bounded identities for operator review: the
                            // first few exact targets plus the total count.
                            let sample = targets
                                .iter()
                                .take(4)
                                .map(wcleaner_core::cleanup_target_identity)
                                .collect::<Vec<_>>();
                            Ok((targets.len(), fingerprint, sample, files_withheld))
                        })
                        .unwrap_or_else(|| Err("install entry vanished".to_string())),
                };
                *outcome_worker.lock().unwrap() = Some(result);
            });
            let state_poll = state.clone();
            let outcome_poll = outcome.clone();
            let loc_label = loc.clone();
            let id_armed = id.clone();
            tasks.spawn(async move {
                loop {
                    zgx::timer::sleep(Duration::from_millis(100)).await;
                    if !matches!(
                        state_poll.with_untracked(Clone::clone),
                        PickerState::Scanning { .. }
                    ) {
                        return;
                    }
                    let result = outcome_poll.lock().unwrap().clone();
                    if let Some(result) = result {
                        match result {
                            Ok((0, _, _, files_withheld)) => {
                                // Nothing to confirm: say why instead of arming
                                // a removal of zero targets.
                                let text = files_withheld.unwrap_or_else(|| {
                                    "Forced scan found nothing that is safe to remove automatically"
                                        .into()
                                });
                                log_action("forced_scan_empty", &text);
                                state_poll.set(PickerState::ActionOutcome { text });
                            }
                            Ok((count, fingerprint, sample, files_withheld)) => {
                                let mut detail = format!(
                                    "{count} approved targets fingerprint {fingerprint}; first targets: {}",
                                    sample.join(" | ")
                                );
                                if let Some(reason) = files_withheld {
                                    detail = format!("{reason} {detail}");
                                }
                                log_action("forced_targets", &detail);
                                log_action(
                                    "forced_scan_readonly",
                                    &format!("scan of {loc_label} complete"),
                                );
                                state_poll.set(PickerState::ForcedArmed {
                                    stable_id: id_armed.clone(),
                                    label: loc_label.clone(),
                                    remnant_summary: detail,
                                    target_fingerprint: fingerprint,
                                });
                            }
                            Err(error) => {
                                log_action("forced_scan_error", &error);
                                state_poll.set(PickerState::ActionOutcome {
                                    text: if error == "cancelled" {
                                        "Forced scan cancelled; nothing changed".into()
                                    } else {
                                        format!("Forced scan failed: {error}")
                                    },
                                });
                            }
                        }
                        return;
                    }
                }
            });
            log_action("forced_scan_started", &loc);
            state.set(PickerState::Scanning { label: loc.clone() });
        }
        ("forced", PickerState::Cancelling { .. }) => {}
        (
            "forced",
            PickerState::Executing {
                label,
                kind: PickerExecutionKind::ForcedRemoval,
            },
        ) => {
            // Controlled interruption: cancellation is cooperative between
            // journaled items — the engine stops before the next mutation
            // and the journal honestly records completed versus remaining.
            if let Some(flag) = scan_cancel.borrow().as_ref() {
                flag.store(true, std::sync::atomic::Ordering::Release);
            }
            scan_cancel.borrow_mut().take();
            log_action(
                "forced_execution_cancel_requested",
                "user pressed F during execution",
            );
            state.set(PickerState::Cancelling { label });
        }
        ("forced", PickerState::Scanning { .. }) => {
            // Cancel the in-flight scan: the scan threads observe the flag
            // between entries and the outcome is discarded — never a mutation.
            if let Some(flag) = scan_cancel.borrow().as_ref() {
                flag.store(true, std::sync::atomic::Ordering::Release);
            }
            scan_cancel.borrow_mut().take();
            log_action("forced_scan_cancelled", "user pressed F during scan");
            state.set(PickerState::ActionOutcome {
                text: "Forced scan cancelled; nothing changed".into(),
            });
        }
        (
            "forced",
            PickerState::ForcedArmed {
                stable_id,
                target_fingerprint,
                label,
                ..
            },
        ) => {
            // The confirmed execution runs off the UI thread: deletion of a
            // large remnant set legitimately takes minutes (each item is a
            // journaled worker roundtrip) and must never freeze the picker.
            let outcome: SharedOutcome<String> = std::sync::Arc::new(std::sync::Mutex::new(None));
            let outcome_worker = outcome.clone();
            let fingerprint_worker = target_fingerprint.clone();
            let exec_cancel = std::sync::Arc::new(std::sync::atomic::AtomicBool::new(false));
            *scan_cancel.borrow_mut() = Some(exec_cancel.clone());
            let operation_id_slot: std::sync::Arc<std::sync::Mutex<Option<String>>> =
                std::sync::Arc::new(std::sync::Mutex::new(None));
            let operation_id_worker = operation_id_slot.clone();
            std::thread::spawn(move || {
                let result = match wcleaner_windows::discover_desktop_installs() {
                    Err(error) => Err(format!("inventory discovery unavailable: {error}")),
                    Ok(entries) => {
                        let entry = entries
                            .iter()
                            .find(|entry| entry.stable_id == stable_id)
                            .cloned();
                        match entry {
                            Some(entry) => crate::execute_journaled_forced_removal(
                                &entry,
                                &fingerprint_worker,
                                Some(exec_cancel),
                                Some(operation_id_worker),
                            ),
                            None => Err("Stale: install entry vanished — refused".into()),
                        }
                    }
                };
                *outcome_worker.lock().unwrap() = Some(result);
            });
            // One read-only connection per forced-removal attempt, opened and
            // queried on this progress thread — never on the UI thread and
            // never by loading the newest history records.
            let progress: std::sync::Arc<std::sync::Mutex<Option<(usize, usize)>>> =
                std::sync::Arc::new(std::sync::Mutex::new(None));
            let progress_stop = std::sync::Arc::new(std::sync::atomic::AtomicBool::new(false));
            let progress_worker = progress.clone();
            let progress_stop_worker = progress_stop.clone();
            let operation_id_progress = operation_id_slot.clone();
            std::thread::spawn(move || {
                let mut store: Option<wcleaner_storage::ReadOnlyStore> = None;
                let mut open_attempts = 0u32;
                while !progress_stop_worker.load(std::sync::atomic::Ordering::Acquire) {
                    if let Some(operation_id) = operation_id_progress.lock().unwrap().clone() {
                        if store.is_none()
                            && open_attempts < 10
                            && crate::desktop_history_database().is_file()
                        {
                            open_attempts += 1;
                            store = crate::open_history_read_only().ok();
                        }
                        if let Some(store) = store.as_ref()
                            && let Some(update) =
                                crate::forced_removal_progress_with_store(store, &operation_id)
                        {
                            let mut slot = progress_worker.lock().unwrap();
                            if slot.as_ref().is_none_or(|(done, _)| update.0 >= *done) {
                                *slot = Some(update);
                            }
                        }
                    }
                    std::thread::sleep(Duration::from_millis(400));
                }
            });
            let state_poll = state.clone();
            let outcome_poll = outcome.clone();
            let label_progress = label.clone();
            let progress_poll = progress.clone();
            let stop_guard = StopOnDrop(progress_stop);
            tasks.spawn(async move {
                let _stop_guard = stop_guard;
                let mut ticks = 0u32;
                let mut last_progress: Option<(usize, usize)> = None;
                loop {
                    zgx::timer::sleep(Duration::from_millis(150)).await;
                    if !matches!(
                        state_poll.with_untracked(Clone::clone),
                        PickerState::Executing {
                            kind: PickerExecutionKind::ForcedRemoval,
                            ..
                        } | PickerState::Cancelling { .. }
                    ) {
                        return;
                    }
                    // Item progress comes from the background journal reader;
                    // an unavailable journal leaves the base label untouched
                    // and never infers completion.
                    ticks += 1;
                    if ticks.is_multiple_of(10) {
                        let progress = *progress_poll.lock().unwrap();
                        if let Some((done, total)) = progress
                            && last_progress != Some((done, total))
                        {
                            last_progress = Some((done, total));
                            log_action("forced_progress", &format!("{done}/{total}"));
                            let progress_label =
                                format!("{label_progress} ({done} of {total} items)");
                            state_poll.set(
                                if matches!(
                                    state_poll.with_untracked(Clone::clone),
                                    PickerState::Cancelling { .. }
                                ) {
                                    PickerState::Cancelling {
                                        label: progress_label,
                                    }
                                } else {
                                    PickerState::Executing {
                                        label: progress_label,
                                        kind: PickerExecutionKind::ForcedRemoval,
                                    }
                                },
                            );
                        }
                    }
                    let result = outcome_poll.lock().unwrap().clone();
                    if let Some(result) = result {
                        match result {
                            Ok(detail) => {
                                log_action("forced_confirm", &detail);
                                state_poll.set(PickerState::ActionOutcome { text: detail });
                            }
                            Err(error) => {
                                log_action("forced_error", &error);
                                state_poll.set(PickerState::ActionOutcome {
                                    text: format!("Forced removal: {error}"),
                                });
                            }
                        }
                        return;
                    }
                }
            });
            log_action("forced_execution_started", &label);
            state.set(PickerState::Executing {
                label,
                kind: PickerExecutionKind::ForcedRemoval,
            });
        }
        (
            "autoruns",
            PickerState::Resolved {
                install_location: Some(ref install_location),
                ref title,
                ..
            },
        ) => {
            // Startup controls handoff: opens the main shell's autoruns
            // module pre-filtered to the uniquely resolved install's
            // location, where the journaled reversible enable/disable
            // operations live. Read-only here; mutation happens only in that
            // reviewed surface. Ambiguous targets carry no install location
            // and never fall back to a title-derived startup query.
            let query = install_location.clone();
            let exe = std::env::current_exe().map_err(|e| e.to_string());
            match exe {
                Ok(exe) => {
                    let spawned = std::process::Command::new(exe)
                        .arg("--autoruns-search")
                        .arg(&query)
                        .spawn();
                    match spawned {
                        Ok(_) => {
                            log_action("autoruns_jump", &query);
                            state.set(PickerState::ActionOutcome {
                                text: format!("Startup entries opened for {title}"),
                            });
                        }
                        Err(error) => {
                            log_action("autoruns_error", &error.to_string());
                            state.set(PickerState::ActionOutcome {
                                text: format!("Startup controls jump failed: {error}"),
                            });
                        }
                    }
                }
                Err(error) => {
                    log_action("autoruns_error", &error);
                    state.set(PickerState::ActionOutcome {
                        text: format!("Startup controls jump failed: {error}"),
                    });
                }
            }
        }
        (
            "search",
            PickerState::Resolved {
                ref title,
                ref matched,
                ..
            },
        ) => {
            // In-app inventory search jump, per the offline-first posture:
            // opens the main shell's programs module pre-filtered to the
            // resolved product name. Never a web search and never any
            // automatic network use.
            let exe = std::env::current_exe().map_err(|e| e.to_string());
            match exe {
                Ok(exe) => {
                    let spawned = std::process::Command::new(exe)
                        .arg("--programs-search")
                        .arg(matched.as_deref().unwrap_or(title))
                        .spawn();
                    match spawned {
                        Ok(_) => {
                            log_action("search_jump", matched.as_deref().unwrap_or(title));
                            state.set(PickerState::ActionOutcome {
                                text: format!("Inventory search opened for {title}"),
                            });
                        }
                        Err(error) => {
                            log_action("search_error", &error.to_string());
                            state.set(PickerState::ActionOutcome {
                                text: format!("Search jump failed: {error}"),
                            });
                        }
                    }
                }
                Err(error) => {
                    log_action("search_error", &error);
                    state.set(PickerState::ActionOutcome {
                        text: format!("Search jump failed: {error}"),
                    });
                }
            }
        }
        (
            "details",
            PickerState::Resolved {
                process_id: Some(process_id),
                ref title,
                ..
            },
        ) => {
            // Read-only process details query WMI through PowerShell; run it
            // off the UI thread and poll the outcome like the other actions.
            let title = title.clone();
            let outcome: SharedOutcome<String> = std::sync::Arc::new(std::sync::Mutex::new(None));
            let outcome_worker = outcome.clone();
            std::thread::spawn(move || {
                let result = match wcleaner_windows::process_details(process_id) {
                    Ok(Some(details)) => {
                        let summary = format!(
                            "pid {} · {} · user {} · working set {} · cmd {}",
                            details.process_id,
                            details.executable_path.as_deref().unwrap_or("unknown path"),
                            details.user.as_deref().unwrap_or("unknown"),
                            details
                                .working_set_bytes
                                .map(|bytes| format!("{} MB", bytes / (1024 * 1024)))
                                .unwrap_or_else(|| "unknown".into()),
                            details
                                .command_line
                                .as_deref()
                                .unwrap_or("unavailable")
                                .chars()
                                .take(80)
                                .collect::<String>(),
                        );
                        log_action("process_details", &summary);
                        Ok(format!("{title}: {summary}"))
                    }
                    Ok(None) => {
                        log_action("process_details_stale", &format!("pid {process_id}"));
                        Ok("Process already exited — no details".to_string())
                    }
                    Err(error) => {
                        log_action("process_details_error", &error);
                        Ok(format!("Details unavailable: {error}"))
                    }
                };
                *outcome_worker.lock().unwrap() = Some(result);
            });
            let state_poll = state.clone();
            tasks.spawn(async move {
                loop {
                    zgx::timer::sleep(Duration::from_millis(50)).await;
                    let result = outcome.lock().unwrap().clone();
                    if let Some(result) = result {
                        let _ = match result {
                            Ok(text) => state_poll.set(PickerState::ActionOutcome { text }),
                            Err(error) => state_poll.set(PickerState::ActionOutcome {
                                text: format!("Details unavailable: {error}"),
                            }),
                        };
                        return;
                    }
                }
            });
        }
        (
            "uninstall",
            PickerState::Resolved {
                stable_id: Some(id),
                install_location: Some(loc),
                ref title,
                ..
            },
        ) => {
            // Stale rejection before arming: the install location must still
            // exist. The second invocation is the confirmation.
            if !std::path::Path::new(&loc).is_dir() {
                log_action("uninstall_stale_refused", &loc);
                state.set(PickerState::ActionOutcome {
                    text: format!("Stale: {loc} no longer exists — refused"),
                });
                return;
            }
            log_action("uninstall_armed", &id);
            state.set(PickerState::UninstallArmed {
                stable_id: id,
                label: title.clone(),
                unsigned_sha256: None,
            });
        }
        (
            "uninstall",
            PickerState::UninstallArmed {
                stable_id,
                label,
                unsigned_sha256,
            },
        ) => {
            log_action("uninstall_confirm", &stable_id);
            // Discovery and stale re-verification run off the UI thread;
            // pointer-down and state changes cancel before any execution.
            let cancel = std::sync::Arc::new(std::sync::atomic::AtomicBool::new(false));
            *scan_cancel.borrow_mut() = Some(cancel.clone());
            let outcome: SharedOutcome<crate::VendorUninstallOutcome> =
                std::sync::Arc::new(std::sync::Mutex::new(None));
            let outcome_worker = outcome.clone();
            let cancel_worker = cancel.clone();
            let stable_id_worker = stable_id.clone();
            let label_poll = label.clone();
            std::thread::spawn(move || {
                let result = match wcleaner_windows::discover_desktop_installs() {
                    Err(error) => Err(format!("inventory discovery unavailable: {error}")),
                    Ok(entries) => {
                        let entry = entries
                            .iter()
                            .find(|entry| entry.stable_id == stable_id_worker)
                            .cloned();
                        if cancel_worker.load(std::sync::atomic::Ordering::Acquire) {
                            Err("Stale: picker changed before uninstall started — refused".into())
                        } else {
                            match entry {
                                None => {
                                    Err("Stale: inventory entry no longer exists — refused".into())
                                }
                                Some(entry) => {
                                    if cancel_worker.load(std::sync::atomic::Ordering::Acquire) {
                                        Err(
                                            "Stale: picker changed before uninstall started — refused"
                                                .into(),
                                        )
                                    } else {
                                        crate::execute_vendor_uninstall_entry(
                                            &entry,
                                            unsigned_sha256.as_deref(),
                                        )
                                    }
                                }
                            }
                        }
                    }
                };
                *outcome_worker.lock().unwrap() = Some(result);
            });
            let state_poll = state.clone();
            let outcome_poll = outcome.clone();
            let cancel_poll = cancel;
            tasks.spawn(async move {
                loop {
                    zgx::timer::sleep(Duration::from_millis(150)).await;
                    if !matches!(
                        state_poll.with_untracked(Clone::clone),
                        PickerState::Executing {
                            kind: PickerExecutionKind::VendorUninstall,
                            ..
                        }
                    ) {
                        cancel_poll.store(true, std::sync::atomic::Ordering::Release);
                        return;
                    }
                    let result = outcome_poll.lock().unwrap().clone();
                    if let Some(result) = result {
                        match result {
                            Ok(crate::VendorUninstallOutcome::UnsignedNeedsApproval { sha256 }) => {
                                log_action("uninstall_unsigned_armed", &stable_id);
                                state_poll.set(PickerState::UninstallArmed {
                                    stable_id: stable_id.clone(),
                                    label: label_poll.clone(),
                                    unsigned_sha256: Some(sha256),
                                });
                            }
                            Ok(crate::VendorUninstallOutcome::Completed(message)) => {
                                log_action("uninstall_completed", &message);
                                state_poll.set(PickerState::ActionOutcome { text: message });
                            }
                            Err(error) => {
                                log_action("uninstall_failed", &error);
                                let text = if error.starts_with("Stale:") {
                                    error
                                } else {
                                    format!("Uninstall failed: {error}")
                                };
                                state_poll.set(PickerState::ActionOutcome { text });
                            }
                        }
                        return;
                    }
                }
            });
            state.set(PickerState::Executing {
                label: format!("vendor uninstall of {label}"),
                kind: PickerExecutionKind::VendorUninstall,
            });
        }
        _ => {}
    }
}

fn action_button(label: &str, on_click: impl FnMut() + 'static) -> View {
    button()
        .h(26.)
        .child(text(label).text_size(10.))
        .on_click(on_click)
        .on_event(|cx| {
            // Action presses must not arm a drag at the root.
            if matches!(cx.event, zgx::input::InputEvent::PointerDown { .. }) {
                cx.stop_propagation();
            }
        })
}
