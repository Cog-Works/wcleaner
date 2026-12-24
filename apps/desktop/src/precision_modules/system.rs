use super::*;

fn tool_glyph(program: &str) -> &'static str {
    let basename = program.rsplit(['/', '\\']).next().unwrap_or(program);
    match basename.to_ascii_lowercase().as_str() {
        "cleanmgr.exe" | "dfrgui.exe" | "diskmgmt.msc" => "hard-drive",
        "rstrui.exe" => "undo-2",
        "regedit.exe" => "blocks",
        "taskmgr.exe" | "perfmon.exe" | "resmon.exe" => "activity",
        "cmd.exe" | "powershell.exe" => "terminal",
        _ => "wrench",
    }
}

pub(crate) fn windows_tools_list(
    offset: Signal<f32>,
    tools: Rc<Vec<wcleaner_windows::WindowsToolStatus>>,
    tools_error: Option<String>,
    search: &str,
    exec: Option<Rc<DesktopExec>>,
    language: &str,
) -> View {
    use wcleaner_core::windows_tools::{
        WindowsToolLaunchSpec, WindowsToolOrigin, resolve_windows_tool_launch,
    };
    let c = colors();
    let mut cards = Vec::new();
    // Pin the common maintenance utilities in the design's order without
    // disturbing catalog order within the remaining or custom entries.
    let mut visible: Vec<_> = tools
        .iter()
        .filter(|tool| {
            search.is_empty()
                || tool.spec.name.to_lowercase().contains(search)
                || tool.spec.id.to_lowercase().contains(search)
                || tool.spec.program.to_lowercase().contains(search)
        })
        .collect();
    visible.sort_by_key(|tool| match tool.spec.id.as_str() {
        "disk-cleanup" => 0,
        "system-restore" => 1,
        "resource-monitor" => 2,
        "registry-editor" => 3,
        _ => 4,
    });
    for tool in visible {
        let spec = &tool.spec;
        let launch_spec = WindowsToolLaunchSpec::for_tool(spec.id.clone());
        let needs_confirmation = resolve_windows_tool_launch(spec, &launch_spec)
            .map(|invocation| invocation.confirmation_required)
            .unwrap_or(spec.changes_system_state);
        let exec_for_click = exec.clone();
        let tool_for_click = tool.clone();
        let cancelled_text = trf(language, "tools.launch-cancelled", &[&spec.name]);
        let launching_text = trf(language, "tools.launching", &[&spec.name]);
        let launch_caption = if !tool.available {
            "tools.unavailable"
        } else if needs_confirmation {
            "tools.confirm-launch"
        } else {
            "tools.launch"
        };
        let launch = icon_action("arrow-up-right", tr(language, launch_caption), false)
            .max_w_percent(100.)
            .px(space::GROUP)
            .accessible_label(format!("{} · {}", tr(language, launch_caption), spec.name))
            .disabled(!tool.available || exec.is_none())
            .on_click(move || {
                let Some(exec) = exec_for_click.clone() else {
                    return;
                };
                let tool = tool_for_click.clone();
                let launch_spec = launch_spec.clone();
                if needs_confirmation
                    && !wcleaner_windows::confirm_windows_tool_state_change(
                        &tool.spec.name,
                        &tool.spec.side_effect,
                    )
                {
                    exec.status.set(cancelled_text.clone());
                    return;
                }
                spawn_tool_launch(
                    &exec,
                    launching_text.clone(),
                    move || {
                        wcleaner_engine::windows_tools::validate_windows_tool_launch(
                            &launch_spec,
                            needs_confirmation,
                        )
                        .map_err(|error| error.to_string())?;
                        let mut store = wcleaner_storage::Store::open(
                            desktop_history_database(),
                        )
                        .map_err(|error| {
                            format!(
                                "Windows tool launch history unavailable; no process started: {error}"
                            )
                        })?;
                        wcleaner_engine::windows_tools::launch_windows_tool(
                            &launch_spec,
                            &tool,
                            needs_confirmation,
                            Some(&mut store),
                        )
                        .map(|outcome| {
                            let process = outcome
                                .process_id
                                .map(|process_id| format!("pid {process_id}"))
                                .unwrap_or_else(|| {
                                    "process id unavailable".into()
                                });
                            let elevation = if outcome.elevation_brokered {
                                "through the authenticated elevated helper"
                            } else {
                                "directly"
                            };
                            let history = if let Some(error) = outcome.history_error {
                                format!("; history recording degraded: {error}")
                            } else {
                                "; journaled as process-start evidence".into()
                            };
                            let inventory_warning = outcome
                                .inventory_warning
                                .map(|warning| format!("; {warning}"))
                                .unwrap_or_default();
                            format!(
                                "{} process started ({process}, {elevation}){history}{inventory_warning}; launch only - completion/repair not evaluated",
                                tool.spec.name
                            )
                        })
                        .map_err(|error| {
                            format!("{} launch failed: {error}", tool.spec.name)
                        })
                    },
                );
            });
        let elevation = if spec.requires_elevation {
            badge(
                copy(language, "Needs admin", "Adminrechte nötig"),
                c.caution,
                c.caution_soft,
            )
        } else {
            active_badge(copy(language, "No admin", "Ohne Admin"), true)
        };
        let mut top = cluster().child(title(spec.name.clone()));
        if spec.origin == WindowsToolOrigin::Custom {
            top = top.child(badge(
                copy(language, "Custom", "Benutzerdefiniert"),
                c.caution,
                c.caution_soft,
            ));
        }
        let help = if let Some(section) = &spec.manual_section {
            format!(
                "{}{}",
                spec.help_summary,
                trf(language, "tools.manual-section", &[section])
            )
        } else {
            spec.help_summary.clone()
        };
        // Keep state-changing warnings visible at all times. Expose the full
        // manual entry, effect, launch target and completion policy in a
        // keyboard-accessible disclosure, not a hover-only tooltip.
        let summary = if needs_confirmation {
            note(spec.side_effect.clone()).text_color(rgb(c.caution))
        } else {
            let first = spec
                .help_summary
                .split_inclusive(". ")
                .next()
                .unwrap_or_default();
            note(first.trim().to_owned())
        };
        let mut information = identity().child(top).child(summary);
        if !tool.available || spec.origin == WindowsToolOrigin::Custom {
            information = information
                .child(note(tool.availability_detail.clone()).text_color(rgb(c.caution)));
        }
        let mut details = column()
            .w_full()
            .px(space::PAGE)
            .py(space::PANEL)
            .gap(space::RELATED)
            .child(mono(spec.program.clone(), 11., c.secondary))
            .child(note(help));
        if !needs_confirmation {
            details = details.child(note(spec.side_effect.clone()));
        }
        details = details.child(note(spec.completion_behavior.clone()));
        if tool.available && spec.origin != WindowsToolOrigin::Custom {
            details = details.child(note(tool.availability_detail.clone()));
        }
        let name = spec
            .program
            .rsplit(['/', '\\'])
            .next()
            .unwrap_or(&spec.program)
            .to_owned();
        let label = format!("Details · {}", spec.name);
        let tile = glyph_tile(tool_glyph(&spec.program), cards.len(), 46.);
        cards.push(component(move |cx| {
            let opened = cx.state(false);
            let toggle = opened.clone();
            let expanded = opened.clone();
            let chevron = opened.clone();
            let disclosure = button()
                .flex_row()
                .items_center()
                .gap(space::RELATED)
                .px(space::TIGHT)
                .py(space::TIGHT)
                .rounded(space::TIGHT)
                .min_w(0.)
                .border(0.)
                .bg(c.fill(c.sidebar))
                .max_w_percent(100.)
                .hover(move |s| s.bg(c.fill(c.hover)))
                .focus(move |s| s.outline(2., rgb(c.accent)).outline_offset(-2.))
                .accessible_label(label)
                .expanded_when(move || expanded.get())
                .on_click(move || {
                    toggle.update(|value| *value = !*value);
                })
                .child(note(name).text_size(scaled_font(14.)).min_w(0.).truncate())
                .child(switch(
                    move || chevron.get(),
                    move |open, _| {
                        icon(
                            if open {
                                "chevron-down"
                            } else {
                                "chevron-right"
                            },
                            c.secondary,
                            16.,
                        )
                    },
                ));
            column()
                .w_full()
                .child(
                    record()
                        .child(record_identity(tile, information))
                        .child(table_cell(210.).child(disclosure))
                        .child(table_cell(STATUS_WIDTH).child(elevation))
                        .child(table_cell(LAUNCH_WIDTH).child(launch)),
                )
                .child(details.reactive_style(move || {
                    if opened.get() {
                        Styles::new().flex().flex_col()
                    } else {
                        Styles::new().hidden()
                    }
                }))
        }));
    }
    let mut body = stack();
    if let Some(error) = tools_error {
        body = body
            .child(note(trf(language, "tools.load-error", &[&error])).text_color(rgb(c.caution)));
    }
    let header = table_header(
        [
            copy(language, "Utility", "Dienstprogramm"),
            copy(language, "Executable", "Programmdatei"),
            copy(language, "Access", "Zugriff"),
        ],
        210.,
        true,
    );
    body = body.child(table(header,cards,search,language))
        .child(notice("shield-alert",c.caution,copy(language,
            "Tools marked for confirmation can change your system. A recorded launch does not mean the task completed.",
            "Bestätigungspflichtige Tools können Ihr System verändern. Ein protokollierter Start ist kein Abschlussnachweis.")));
    page(
        copy(
            language,
            "Open a Windows utility and check whether it needs administrator access.",
            "Windows-Dienstprogramme öffnen und erforderliche Administratorrechte prüfen.",
        ),
        None,
        offset,
        body,
    )
}

fn state(language: &str, value: &str, protected: bool) -> View {
    if protected {
        badge(
            trf(language, "autoruns.protected-suffix", &[value]),
            colors().caution,
            colors().caution_soft,
        )
    } else {
        active_badge(
            value,
            matches!(
                value.to_ascii_lowercase().as_str(),
                "enabled" | "running" | "ready"
            ),
        )
    }
}

fn autorun_entry(
    index: usize,
    glyph: &str,
    label: String,
    detail: String,
    command: String,
    controls: View,
) -> View {
    let mut info = identity().child(title(label));
    if !command.is_empty() {
        info = info.child(note(command));
    }
    record()
        .child(record_identity(glyph_tile(glyph, index, 46.), info))
        .child(table_cell(170.).child(note(detail).text_size(scaled_font(14.)).max_w_percent(100.)))
        .child(table_cell(STATUS_WIDTH).child(controls.max_w_percent(100.)))
}

fn startup_glyph(name: &str) -> &'static str {
    let name = name.to_lowercase();
    if ["docker", "podman", "container"]
        .iter()
        .any(|term| name.contains(term))
    {
        "container"
    } else if ["steam", "xbox", "game"]
        .iter()
        .any(|term| name.contains(term))
    {
        "gamepad-2"
    } else {
        "rocket"
    }
}

// A successful rescan, not a pending click, sets the enabled state.
fn startup_switch(enabled: bool, name: &str, language: &str) -> View {
    let c = colors();
    let caption = tr(
        language,
        if enabled {
            "autoruns.enabled"
        } else {
            "autoruns.disabled"
        },
    );
    let change = tr(
        language,
        if enabled {
            "autoruns.disable"
        } else {
            "autoruns.enable"
        },
    );
    let track = row()
        .size(40., 24.)
        .rounded(12.)
        .shrink_0()
        .p(space::TIGHT)
        .items_center()
        .border(if c.contrast() { 1. } else { 0. })
        .border_color(rgb(c.primary))
        .bg(rgb(switch_track(enabled)));
    let knob = format!("startup {name} {caption}");
    button()
        .flex_row()
        .items_center()
        .justify_start()
        .gap(space::GROUP)
        .py(space::RELATED)
        .px(space::TIGHT)
        .rounded(6.)
        .border(0.)
        .bg(c.fill(c.sidebar))
        .hover(move |s| s.bg(c.fill(c.hover)))
        .focus(move |s| s.outline(2., rgb(c.accent)).outline_offset(-2.))
        .role(zgx::semantics::Role::CheckBox)
        .checked_when(move || enabled)
        .accessible_label(format!("{name} · {caption} · {change}"))
        .child(track.child(crate::motion::travel(
            &knob,
            if enabled { 16. } else { 0. },
            div().size(16., 16.).rounded(8.).bg(rgb(if enabled {
                c.on_accent()
            } else {
                c.primary
            })),
        )))
        .child(
            title(caption)
                .text_size(scaled_font(14.))
                .font_weight(400)
                .min_w(0.),
        )
}

#[allow(clippy::too_many_arguments)]
pub(crate) fn autoruns_list(
    entries: Rc<Vec<wcleaner_windows::StartupEntry>>,
    services: Rc<Vec<wcleaner_windows::ServiceEntry>>,
    scheduled_tasks: Rc<Vec<wcleaner_windows::ScheduledTaskEntry>>,
    search: &str,
    exec: Option<Rc<DesktopExec>>,
    language: &str,
    offset: Signal<f32>,
    tab: Signal<usize>,
) -> View {
    let c = colors();
    let current = tab.with_untracked(|index| *index).min(2);
    let (glide, mut tabs) = sliding_tabs("autoruns");
    let sections = [
        copy(language, "Startup", "Autostart").to_owned(),
        tr(language, "autoruns.services"),
        copy(language, "Tasks", "Aufgaben").to_owned(),
    ];
    for (index, label) in sections.into_iter().enumerate() {
        let tab = tab.clone();
        let offset = offset.clone();
        tabs = tabs.child(
            choice_in(&glide, label, index == current)
                .py(space::TIGHT)
                .id(format!("autoruns-tab-{index}"))
                .on_click(move || {
                    offset.set(0.);
                    tab.set(index);
                }),
        );
    }
    let mut rows = Vec::new();
    match current {
        0 => {
            for entry in entries
                .iter()
                .filter(|entry| {
                    !entry.source.starts_with("service:")
                        && !entry.source.starts_with("scheduled-task:")
                        && (search.is_empty()
                            || entry.name.to_lowercase().contains(search)
                            || entry.command.to_lowercase().contains(search)
                            || entry.source.to_lowercase().contains(search)
                            || entry
                                .publisher
                                .as_deref()
                                .unwrap_or_default()
                                .to_lowercase()
                                .contains(search))
                })
                .take(200)
            {
                let enabled = entry.enabled;
                let mut controls = startup_switch(enabled, &entry.name, language);
                if let Some(worker) = exec.clone().filter(|_| entry.registry_view.is_some()) {
                    let revision = worker.data.with_untracked(|data| data.revision);
                    let pending = trf(
                        language,
                        if enabled {
                            "autoruns.disabling-entry"
                        } else {
                            "autoruns.enabling-entry"
                        },
                        &[&entry.name],
                    );
                    let target = entry.clone();
                    controls = controls.on_click(move || {
                        if worker.running.with_untracked(|busy| *busy)
                            || worker.data.with_untracked(|data| data.revision != revision)
                        {
                            return;
                        }
                        let target = target.clone();
                        spawn_autoruns_operation(&worker, pending.clone(), move || {
                            execute_startup_state_toggle(&target, !enabled)
                        });
                    });
                } else {
                    controls = controls.disabled(true).tooltip(copy(
                        language,
                        "WCleaner can't switch this one. Use Task Manager, Startup apps.",
                        "WCleaner kann diesen Eintrag nicht umschalten. Nutzen Sie Task-Manager, Autostart.",
                    ));
                }
                rows.push(autorun_entry(
                    rows.len(),
                    startup_glyph(&entry.name),
                    entry.name.clone(),
                    entry
                        .publisher
                        .clone()
                        .unwrap_or_else(|| tr(language, "autoruns.publisher-unknown")),
                    entry.command.clone(),
                    controls,
                ));
            }
        }
        1 => {
            for entry in services
                .iter()
                .filter(|entry| {
                    search.is_empty()
                        || entry.name.to_lowercase().contains(search)
                        || entry.display_name.to_lowercase().contains(search)
                        || entry
                            .path_name
                            .as_deref()
                            .unwrap_or_default()
                            .to_lowercase()
                            .contains(search)
                })
                .take(100)
            {
                let protected = wcleaner_windows::service_protection_reason(&entry.name).is_some();
                let mut controls = cluster().child(state(language, &entry.state, protected));
                let mode = entry.start_mode.to_ascii_lowercase();
                let next = if mode.starts_with("auto") {
                    Some((
                        wcleaner_windows::SERVICE_START_TYPE_MANUAL,
                        "manual",
                        "autoruns.set-manual",
                    ))
                } else if mode.starts_with("manual") || mode.starts_with("demand") {
                    Some((
                        wcleaner_windows::SERVICE_START_TYPE_DISABLED,
                        "disabled",
                        "autoruns.set-disabled",
                    ))
                } else if mode.starts_with("disab") {
                    Some((
                        wcleaner_windows::SERVICE_START_TYPE_AUTOMATIC,
                        "automatic",
                        "autoruns.set-automatic",
                    ))
                } else {
                    None
                };
                if let (Some(worker), Some((value, label, caption))) =
                    (exec.clone().filter(|_| !protected), next)
                {
                    let caption = tr(language, caption);
                    let pending = trf(
                        language,
                        "autoruns.setting-start-type",
                        &[&entry.name, &caption],
                    );
                    let target = entry.clone();
                    controls = controls.child(action(caption).on_click(move || {
                        let target = target.clone();
                        spawn_autoruns_operation(&worker, pending.clone(), move || {
                            execute_service_start_type(&target, value, label)
                        });
                    }));
                }
                rows.push(autorun_entry(
                    rows.len(),
                    "container",
                    entry.display_name.clone(),
                    format!(
                        "{} · {} · {}",
                        entry.name,
                        entry
                            .publisher
                            .clone()
                            .unwrap_or_else(|| tr(language, "autoruns.publisher-unknown")),
                        entry.start_mode
                    ),
                    entry.path_name.clone().unwrap_or_default(),
                    controls,
                ));
            }
        }
        _ => {
            for entry in scheduled_tasks
                .iter()
                .filter(|entry| {
                    search.is_empty()
                        || entry.task_name.to_lowercase().contains(search)
                        || entry.task_path.to_lowercase().contains(search)
                        || entry
                            .author
                            .as_deref()
                            .unwrap_or_default()
                            .to_lowercase()
                            .contains(search)
                })
                .take(100)
            {
                let protected = wcleaner_windows::scheduled_task_protection_reason(
                    &entry.task_path,
                    &entry.task_name,
                )
                .is_some();
                let mut controls = cluster().child(state(language, &entry.state, protected));
                if let Some(worker) = exec.clone().filter(|_| !protected) {
                    let disabled = entry.state.to_ascii_lowercase().contains("disabled");
                    let change = tr(
                        language,
                        if disabled {
                            "autoruns.enable"
                        } else {
                            "autoruns.disable"
                        },
                    );
                    let pending = trf(
                        language,
                        if disabled {
                            "autoruns.enabling-task"
                        } else {
                            "autoruns.disabling-task"
                        },
                        &[&entry.task_name],
                    );
                    let target = entry.clone();
                    controls = controls.child(action(change).on_click(move || {
                        let target = target.clone();
                        spawn_autoruns_operation(&worker, pending.clone(), move || {
                            execute_scheduled_task_state(&target, disabled)
                        });
                    }));
                }
                rows.push(autorun_entry(
                    rows.len(),
                    "clock",
                    entry.task_name.clone(),
                    entry
                        .author
                        .clone()
                        .unwrap_or_else(|| tr(language, "autoruns.publisher-unknown")),
                    // A task in the root folder has no path worth a line.
                    Some(entry.task_path.clone())
                        .filter(|path| path != "\\")
                        .unwrap_or_default(),
                    controls,
                ));
            }
        }
    }
    let limit = if current == 0 { 200 } else { 100 };
    let headers = match current {
        0 => [
            copy(language, "Startup item", "Autostart-Eintrag"),
            copy(language, "Publisher", "Herausgeber"),
            "Status",
        ],
        1 => [
            copy(language, "Service", "Dienst"),
            copy(language, "Publisher / Mode", "Herausgeber / Modus"),
            "Status",
        ],
        _ => [
            copy(language, "Scheduled task", "Geplante Aufgabe"),
            copy(language, "Author", "Autor"),
            "Status",
        ],
    };
    let hint = match current {
        0 => copy(
            language,
            "Disabling a startup item does not uninstall the application.",
            "Das Deaktivieren eines Autostarts deinstalliert die App nicht.",
        ),
        1 => copy(
            language,
            "Changing a start type does not stop a running service.",
            "Ändern des Starttyps beendet einen laufenden Dienst nicht.",
        ),
        _ => copy(
            language,
            "Protected tasks are read-only.",
            "Geschützte Aufgaben können nur gelesen werden.",
        ),
    };
    let shown = rows.len();
    let mut body = stack()
        .child(tabs)
        .child(table(
            table_header(headers, 170., false),
            rows,
            search,
            language,
        ))
        .child(notice("info", c.muted, hint));
    if shown == limit {
        body = body.child(note(format!(
            "{} {limit}",
            copy(language, "Showing up to", "Anzeige bis")
        )));
    }
    page(
        copy(
            language,
            "Control which programs launch at sign-in or run in the background.",
            "Festlegen, welche Programme bei der Anmeldung starten oder im Hintergrund laufen.",
        ),
        None,
        offset,
        body,
    )
}
