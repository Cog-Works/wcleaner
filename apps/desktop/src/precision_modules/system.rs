use super::*;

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
    for tool in tools.iter().filter(|tool| {
        search.is_empty()
            || tool.spec.name.to_lowercase().contains(search)
            || tool.spec.id.to_lowercase().contains(search)
            || tool.spec.program.to_lowercase().contains(search)
    }) {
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
        let launch = action(tr(language, launch_caption))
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
                copy(language, "Elevated helper", "Erhöhte Rechte"),
                c.caution,
                c.caution_soft,
            )
        } else {
            active_badge(copy(language, "Unelevated", "Ohne Erhöhung"), true)
        };
        let mut top = cluster().justify_between().child(
            title(spec.name.clone())
                .font_weight(600)
                .text_size(scaled_font(14.)),
        );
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
        let mut information = column()
            .gap(space::TIGHT)
            .grow()
            .child(top.child(elevation))
            .child(summary);
        if !tool.available || spec.origin == WindowsToolOrigin::Custom {
            information = information
                .child(note(tool.availability_detail.clone()).text_color(rgb(c.caution)));
        }
        let mut details = column()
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
                .bg(rgb(c.surface))
                .hover(move |s| s.bg(rgb(c.hover)))
                .focus(move |s| s.outline(2., rgb(c.accent)).outline_offset(-2.))
                .accessible_label(label)
                .expanded_when(move || expanded.get())
                .on_click(move || {
                    toggle.update(|value| *value = !*value);
                })
                .child(mono(name, 11., c.secondary).text_wrap(false).truncate())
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
            card()
                .min_w(0.)
                .min_h(120.)
                .p(space::PANEL)
                .gap(space::RELATED)
                .child(information)
                .child(line())
                .child(
                    row()
                        .w_full()
                        .items_center()
                        .justify_between()
                        .flex_wrap()
                        .gap(space::RELATED)
                        .child(disclosure)
                        .child(launch),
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
    let count = cards.len();
    let mut body = stack();
    if let Some(error) = tools_error {
        body = body
            .child(note(trf(language, "tools.load-error", &[&error])).text_color(rgb(c.caution)));
    }
    if cards.is_empty() {
        body = body.child(records(cards, search, language));
    } else {
        body = body.child(grid(2).children_vec(cards));
    }
    page(
        copy(language, "Windows Tools", "Windows-Tools"),
        trf(language, "tools.shown-note", &[&count.to_string()]),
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

fn autorun_entry(label: String, detail: String, command: String, controls: View) -> View {
    let mut identity = identity().child(cluster().child(title(label)).child(note(detail)));
    if !command.is_empty() {
        identity = identity.child(mono(command, 11., colors().secondary));
    }
    item().child(identity).child(controls)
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
    let mut tabs = cluster()
        .gap(space::TIGHT)
        .bg(rgb(c.surface))
        .border_1()
        .border_color(rgb(c.border))
        .rounded(space::RELATED)
        .p(space::TIGHT);
    let sections = [
        copy(language, "Startup", "Autostart").to_owned(),
        tr(language, "autoruns.services"),
        copy(language, "Tasks", "Aufgaben").to_owned(),
    ];
    for (index, label) in sections.into_iter().enumerate() {
        let tab = tab.clone();
        let offset = offset.clone();
        tabs = tabs.child(
            choice(label, index == current)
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
                let mut controls = cluster().child(active_badge(
                    tr(
                        language,
                        if enabled {
                            "autoruns.enabled"
                        } else {
                            "autoruns.disabled"
                        },
                    ),
                    enabled,
                ));
                if let Some(worker) = exec.clone().filter(|_| entry.registry_view.is_some()) {
                    let change = tr(
                        language,
                        if enabled {
                            "autoruns.disable"
                        } else {
                            "autoruns.enable"
                        },
                    );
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
                    controls = controls.child(action(change).on_click(move || {
                        let target = target.clone();
                        spawn_autoruns_operation(&worker, pending.clone(), move || {
                            execute_startup_state_toggle(&target, !enabled)
                        });
                    }));
                }
                rows.push(autorun_entry(
                    entry.name.clone(),
                    entry.publisher.clone().unwrap_or_default(),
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
                    entry.task_name.clone(),
                    entry.author.clone().unwrap_or_default(),
                    entry.task_path.clone(),
                    controls,
                ));
            }
        }
    }
    let limit = if current == 0 { 200 } else { 100 };
    let summary = format!(
        "{} · {} {} ({limit} {})",
        copy(
            language,
            "Startup entries, services and scheduled tasks",
            "Autostart, Dienste und geplante Aufgaben"
        ),
        rows.len(),
        copy(language, "shown", "sichtbar"),
        copy(language, "max", "max.")
    );
    page(
        copy(language, "Autoruns", "Autostart"),
        summary,
        Some(tabs),
        offset,
        records(rows, search, language),
    )
}
