//! The floating application picker: a small always-on-top window carrying a
//! crosshair. Pressing the crosshair starts a drag; releasing over any window
//! resolves that window to its process and installed product through the
//! hunter identity rules — executable-path matching only, never titles.
//! Escape closes the picker at any time.

use std::time::Duration;

use zgx::compose::prelude::*;
use zgx::input::Key;

#[derive(Clone, Debug, PartialEq)]
enum PickerState {
    Idle,
    Dragging,
    Resolved {
        title: String,
        process_path: Option<String>,
        matched: Option<String>,
        ambiguous: bool,
    },
    Unresolved {
        reason: String,
    },
}

struct PickerEscapeAction;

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
                // held button starts tracking — a click without hold re-arms.
                loop {
                    let (_, _, held) = wcleaner_windows::cursor_position_and_button();
                    if held {
                        break;
                    }
                    if !matches!(state.with_untracked(Clone::clone), PickerState::Dragging) {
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
                                state.set(PickerState::Resolved {
                                    title: identity.title,
                                    process_path: identity.process_path,
                                    matched,
                                    ambiguous: identity.ambiguous,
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
        move || {
            match state.get() {
                PickerState::Idle => {
                    "Hold the crosshair and drag onto a window. Escape closes.".into()
                }
                PickerState::Dragging => "Dragging… release over the target window".into(),
                PickerState::Resolved {
                    title,
                    process_path,
                    matched,
                    ambiguous,
                } => {
                    let path = process_path
                        .unwrap_or_else(|| "(path unknown — protected or elevated)".into());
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
                PickerState::Unresolved { reason } => format!("Unresolved: {reason}"),
            }
        }
    };

    let state_for_press = state.clone();
    column()
        .gap(10.)
        .p(14.)
        .keymap(
            zgx::actions::Keymap::new().bind(
                zgx::actions::KeyBinding::new(
                    [zgx::actions::Keystroke::new(
                        Key::Escape,
                        zgx::input::Modifiers::default(),
                    )],
                    zgx::actions::Action::new(PickerEscapeAction),
                )
                .expect("single-stroke escape binding"),
            ),
        )
        .on_event(move |cx| {
            if cx.phase == zgx::input::EventPhase::Capture {
                return;
            }
            if matches!(cx.event, zgx::input::InputEvent::PointerDown { .. }) {
                state_for_press.set(PickerState::Dragging);
            }
        })
        .on_action(|_action: &PickerEscapeAction, action_cx| {
            action_cx.prevent_default();
            // The picker is a standalone tool window: escape exits it.
            std::process::exit(0);
        })
        .child(text("WCleaner Picker").text_size(15.))
        .child(
            button()
                .w(84.)
                .h(40.)
                .child(text("⊕ drag from here").text_size(13.)),
        )
        .child(text_signal(status_text).text_size(11.))
}
