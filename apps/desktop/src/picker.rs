//! The floating application picker: a small always-on-top window carrying a
//! crosshair. Pressing the crosshair starts a drag; releasing over any window
//! resolves that window to its process and installed product through the
//! hunter identity rules — executable-path matching only, never titles.
//! Escape closes the picker at any time.

use std::time::Duration;

use zgx::compose::prelude::*;

#[derive(Clone, Debug, PartialEq)]
enum PickerState {
    Idle,
    Dragging,
    Resolved {
        title: String,
        process_path: Option<String>,
        matched: Option<String>,
        ambiguous: bool,
        stable_id: Option<String>,
        install_location: Option<String>,
        process_id: u32,
    },
    /// A close request was armed: the next click confirms it. Carries the
    /// identity being closed so a stale resolution can never terminate a
    /// recycled process.
    CloseArmed {
        process_id: u32,
        process_path: String,
        label: String,
    },
    ActionOutcome {
        text: String,
    },
    Unresolved {
        reason: String,
    },
}

pub fn picker_component() -> View {
    component(picker_view)
}

fn picker_view(cx: &mut zgx::compose::Context) -> View {
    let runtime = cx.runtime();
    let state = runtime.signal(PickerState::Idle);

    // Drag tracking: once the crosshair press begins, poll the physical
    // cursor until the button releases — the drag crosses windows the picker
    // does not own, so capture-based delivery cannot follow it. On release,
    // resolve the window under the cursor through hunter identity rules.
    {
        let state = state.clone();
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
                        let entries =
                            wcleaner_windows::discover_desktop_installs().unwrap_or_default();
                        match wcleaner_windows::resolve_window_at_point(x, y, 0, &entries) {
                            Some(identity) if identity.process_id == std::process::id() => {
                                // The picker's own windows are never a target:
                                // a release over the picker is an aborted drag,
                                // not a resolution of the tool itself.
                                state.set(PickerState::Unresolved {
                                    reason: "dropped on the picker itself — drag further".into(),
                                });
                            }
                            Some(identity) => {
                                let matched = identity
                                    .install_matches
                                    .first()
                                    .map(|m| m.display_name.clone());
                                // Validation hook: when WCPICKER_LOG names a file, every
                                // resolution appends one JSON line so harnesses can assert
                                // the identity outcome rather than mere survival.
                                if let Ok(log) = std::env::var("WCPICKER_LOG") {
                                    let line = serde_json::json!({
                                        "title": identity.title,
                                        "process_path": identity.process_path,
                                        "matched": matched,
                                        "ambiguous": identity.ambiguous,
                                        "drop": [x, y],
                                    });
                                    if let Ok(mut f) = std::fs::OpenOptions::new()
                                        .create(true)
                                        .append(true)
                                        .open(&log)
                                    {
                                        use std::io::Write;
                                        let _ = writeln!(f, "{line}");
                                    }
                                }
                                let first = identity.install_matches.first();
                                state.set(PickerState::Resolved {
                                    title: identity.title,
                                    process_path: identity.process_path.clone(),
                                    matched,
                                    ambiguous: identity.ambiguous,
                                    stable_id: first.map(|m| m.stable_id.clone()),
                                    install_location: first.map(|m| m.install_location.clone()),
                                    process_id: identity.process_id,
                                });
                            }
                            None => {
                                state.set(PickerState::Unresolved {
                                    reason: "no window at the drop point".into(),
                                });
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
        move || match state.get() {
            PickerState::Idle => "Hold the crosshair and drag onto a window. Escape closes.".into(),
            PickerState::Dragging => "Dragging… release over the target window".into(),
            PickerState::Resolved {
                title,
                process_path,
                matched,
                ambiguous,
                ..
            } => {
                let path =
                    process_path.unwrap_or_else(|| "(path unknown — protected or elevated)".into());
                match matched {
                    Some(name) if ambiguous => {
                        format!("{title}\n{path}\nMatches: {name} (+ more — ambiguous)")
                    }
                    Some(name) => format!("{title}\n{path}\nMatches: {name}"),
                    None => format!(
                        "{title}\n{path}\nNo installed product matches — safe unresolved state"
                    ),
                }
            }
            PickerState::CloseArmed { label, .. } => {
                format!("Click close again to confirm terminating {label}")
            }
            PickerState::ActionOutcome { text } => text,
            PickerState::Unresolved { reason } => format!("Unresolved: {reason}"),
        }
    };

    let state_for_press = state.clone();
    column()
        .gap(10.)
        .p(14.)
        // Keys with nothing focused must still reach the picker: it is a
        // small tool window whose descendants may hold no focus at all.
        .takes_unfocused_keys()
        .on_event(move |cx| {
            if cx.phase == zgx::input::EventPhase::Capture {
                return;
            }
            if matches!(cx.event, zgx::input::InputEvent::PointerDown { .. }) {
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
                std::process::exit(0);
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
                    _ => None,
                };
                if let Some(action) = action {
                    perform_action(&state_for_press, action);
                }
            }
        })
        .child(text("WCleaner Picker").text_size(15.))
        .child(
            button()
                .w(84.)
                .h(40.)
                .child(text("⊕ drag from here").text_size(13.)),
        )
        .child(text_signal(status_text).text_size(11.))
        .child(
            row()
                .gap(6.)
                .child({
                    let state = state.clone();
                    action_button("open location", move || {
                        let resolved = state.with_untracked(Clone::clone);
                        if let PickerState::Resolved {
                            install_location: Some(loc),
                            ..
                        } = resolved
                        {
                            // Stale rejection: the location must still exist on
                            // disk; a removed product never opens a wrong path.
                            if std::path::Path::new(&loc).is_dir() {
                                let _ = std::process::Command::new("explorer")
                                    .arg(&loc)
                                    .spawn();
                                state.set(PickerState::ActionOutcome {
                                    text: format!("Opened {loc}"),
                                });
                            } else {
                                state.set(PickerState::ActionOutcome {
                                    text: format!("Stale: {loc} no longer exists"),
                                });
                            }
                        }
                    })
                })
                .child({
                    let state = state.clone();
                    action_button("close app", move || {
                        let current = state.with_untracked(Clone::clone);
                        match current {
                            PickerState::Resolved {
                                process_id,
                                process_path: Some(path),
                                ref title,
                                ..
                            } => {
                                // First click arms only — the confirmed close the
                                // acceptance requires is the second click.
                                log_action("close_armed", &format!("pid {process_id}"));
                                state.set(PickerState::CloseArmed {
                                    process_id,
                                    process_path: path,
                                    label: title.clone(),
                                });
                            }
                            PickerState::CloseArmed {
                                process_id,
                                process_path,
                                ..
                            } => {
                                // Stale-identity rejection: the process must still
                                // be the exact image that was resolved. A recycled
                                // pid running anything else is never terminated.
                                if wcleaner_windows::process_image_matches(
                                    process_id,
                                    &process_path,
                                ) {
                                    let ok =
                                        wcleaner_windows::terminate_process_by_id(process_id);
                                    log_action("close_confirm", &format!("pid {process_id} ok {ok}"));
                                    state.set(PickerState::ActionOutcome {
                                        text: if ok {
                                            format!("Process {process_id} terminated")
                                        } else {
                                            format!("Could not terminate process {process_id}")
                                        },
                                    });
                                } else {
                                    log_action("close_stale_refused", &format!("pid {process_id}"));
                                    state.set(PickerState::ActionOutcome {
                                        text: "Stale identity: process no longer runs the resolved image — refused".into(),
                                    });
                                }
                            }
                            _ => {}
                        }
                    })
                })
                .child({
                    let state = state.clone();
                    action_button("uninstall", move || {
                        let resolved = state.with_untracked(Clone::clone);
                        if let PickerState::Resolved {
                            stable_id: Some(id),
                            install_location: Some(loc),
                            ..
                        } = resolved
                        {
                            // Stale rejection before handoff: the install location
                            // must still exist, then the interactive CLI takes over
                            // in its own console so approval stays with the user.
                            if !std::path::Path::new(&loc).is_dir() {
                                state.set(PickerState::ActionOutcome {
                                    text: format!("Stale: {loc} no longer exists — refused"),
                                });
                                return;
                            }
                            let cli = std::env::current_exe()
                                .ok()
                                .and_then(|p| p.parent().map(|d| d.join("wcleaner-cli.exe")));
                            let outcome = match cli {
                                Some(cli) if cli.is_file() => {
                                    let db = dirs_or_default_database();
                                    std::process::Command::new("cmd")
                                        .args([
                                            "/c",
                                            "start",
                                            "wcleaner-uninstall",
                                            &cli.to_string_lossy(),
                                            "uninstall",
                                            "execute-vendor",
                                            "--stable-id",
                                            &id,
                                            "--database",
                                            &db,
                                        ])
                                        .spawn()
                                        .map(|_| format!("Uninstall console opened for {id}"))
                                        .unwrap_or_else(|e| format!("Handoff failed: {e}"))
                                }
                                _ => "wcleaner-cli.exe not found beside the desktop binary".into(),
                            };
                            state.set(PickerState::ActionOutcome { text: outcome });
                        }
                    })
                }),
        )
}

fn log_action(event: &str, detail: &str) {
    if let Ok(log) = std::env::var("WCPICKER_LOG") {
        let line = serde_json::json!({"action": event, "detail": detail});
        if let Ok(mut f) = std::fs::OpenOptions::new()
            .create(true)
            .append(true)
            .open(&log)
        {
            use std::io::Write;
            let _ = writeln!(f, "{line}");
        }
    }
}

/// The picker actions, shared by the buttons and the keyboard accelerators
/// (L = open location, C = confirmed close, U = uninstall handoff). Keyboard
/// invocation exists because the picker is a tool window: every action stays
/// reachable even where pointer hit-testing is unreliable.
fn perform_action(state: &zgx::reactive::Signal<PickerState>, action: &str) {
    let current = state.with_untracked(Clone::clone);
    match (action, current) {
        (
            "open",
            PickerState::Resolved {
                install_location: Some(loc),
                ..
            },
        ) => {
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
                process_id,
                process_path: Some(path),
                ref title,
                ..
            },
        ) => {
            log_action("close_armed", &format!("pid {process_id}"));
            state.set(PickerState::CloseArmed {
                process_id,
                process_path: path,
                label: title.clone(),
            });
        }
        (
            "close",
            PickerState::CloseArmed {
                process_id,
                process_path,
                ..
            },
        ) => {
            if wcleaner_windows::process_image_matches(process_id, &process_path) {
                let ok = wcleaner_windows::terminate_process_by_id(process_id);
                log_action("close_confirm", &format!("pid {process_id} ok {ok}"));
                state.set(PickerState::ActionOutcome {
                    text: if ok {
                        format!("Process {process_id} terminated")
                    } else {
                        format!("Could not terminate process {process_id}")
                    },
                });
            } else {
                log_action("close_stale_refused", &format!("pid {process_id}"));
                state.set(PickerState::ActionOutcome {
                    text: "Stale identity: process no longer runs the resolved image — refused"
                        .into(),
                });
            }
        }
        (
            "uninstall",
            PickerState::Resolved {
                stable_id: Some(id),
                install_location: Some(loc),
                ..
            },
        ) => {
            if !std::path::Path::new(&loc).is_dir() {
                log_action("uninstall_stale_refused", &loc);
                state.set(PickerState::ActionOutcome {
                    text: format!("Stale: {loc} no longer exists — refused"),
                });
                return;
            }
            let cli = std::env::current_exe()
                .ok()
                .and_then(|p| p.parent().map(|d| d.join("wcleaner-cli.exe")));
            let outcome = match cli {
                Some(cli) if cli.is_file() => {
                    let db = dirs_or_default_database();
                    std::process::Command::new("cmd")
                        .args([
                            "/c",
                            "start",
                            "wcleaner-uninstall",
                            &cli.to_string_lossy(),
                            "uninstall",
                            "execute-vendor",
                            "--stable-id",
                            &id,
                            "--database",
                            &db,
                        ])
                        .spawn()
                        .map(|_| {
                            log_action("uninstall_handoff", &id);
                            format!("Uninstall console opened for {id}")
                        })
                        .unwrap_or_else(|e| format!("Handoff failed: {e}"))
                }
                _ => "wcleaner-cli.exe not found beside the desktop binary".into(),
            };
            state.set(PickerState::ActionOutcome { text: outcome });
        }
        _ => {}
    }
}

fn action_button(label: &'static str, on_click: impl FnMut() + 'static) -> View {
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

fn dirs_or_default_database() -> String {
    let base = std::env::var("PROGRAMDATA").unwrap_or_else(|_| r"C:\ProgramData".into());
    format!(r"{base}\WCleaner\wcleaner.db")
}
