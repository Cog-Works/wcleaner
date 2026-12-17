use super::*;

pub(crate) fn trace_logs_list(
    entries: Rc<Vec<wcleaner_trace_library::TraceLogSummary>>,
    load_error: Option<&str>,
    search: &str,
    context: TraceListContext,
    language: &str,
) -> View {
    let c = colors();
    let TraceListContext {
        exec,
        trace_ui,
        armed_uninstall,
    } = context;
    let filtered = entries
        .iter()
        .filter(|entry| {
            search.is_empty()
                || entry.log_id.to_lowercase().contains(search)
                || entry.display_name.to_lowercase().contains(search)
                || entry
                    .product_id
                    .as_deref()
                    .unwrap_or_default()
                    .to_lowercase()
                    .contains(search)
                || entry
                    .version
                    .as_deref()
                    .unwrap_or_default()
                    .to_lowercase()
                    .contains(search)
        })
        .cloned()
        .collect::<Vec<_>>();

    let rows = filtered
        .iter()
        .take(200)
        .cloned()
        .enumerate()
        .map(|(index, entry)| {
            let log_id = entry.log_id.clone();
            let mut action_row = row().gap(space::RELATED).flex_wrap().items_center();
            let mut export_row = row().gap(space::RELATED).flex_wrap().items_center();
            if let Some((exec_action, trace_action)) = exec.clone().zip(trace_ui.clone()) {
                let inspect_exec = exec_action.clone();
                let inspect_trace = trace_action.clone();
                let inspect_id = log_id.clone();
                action_row = action_row.child(trace_action_button(
                    tr(language, "trace.inspect"),
                    false,
                    move || {
                        spawn_trace_detail_load(&inspect_exec, &inspect_trace, inspect_id.clone());
                    },
                ));
                let rename_exec = exec_action.clone();
                let rename_trace = trace_action.clone();
                let rename_id = log_id.clone();
                action_row = action_row.child(trace_action_button(
                    tr(language, "trace.rename"),
                    false,
                    move || {
                        let new_name = rename_trace
                            .rename_input
                            .with_untracked(|value| value.clone());
                        let operation_id = rename_id.clone();
                        let detail_trace = rename_trace.clone();
                        let detail_id = rename_id.clone();
                        spawn_desktop_operation(
                            &rename_exec,
                            format!("renaming trace log `{rename_id}`..."),
                            move || execute_trace_rename(operation_id, new_name),
                            move |exec| {
                                let inspecting =
                                    detail_trace.detail_state.lock().unwrap().log_id.as_deref()
                                        == Some(detail_id.as_str());
                                if inspecting {
                                    spawn_trace_detail_load(exec, &detail_trace, detail_id.clone());
                                }
                            },
                        );
                    },
                ));
                let icon_exec = exec_action.clone();
                let icon_trace = trace_action.clone();
                let icon_id = log_id.clone();
                action_row = action_row.child(trace_action_button(
                    tr(language, "trace.change-icon"),
                    false,
                    move || {
                        spawn_trace_icon_dialog(
                            icon_exec.clone(),
                            icon_trace.clone(),
                            icon_id.clone(),
                        );
                    },
                ));
                let clear_exec = exec_action.clone();
                let clear_id = log_id.clone();
                action_row = action_row.child(trace_action_button(
                    tr(language, "trace.clear-icon"),
                    !entry.has_icon,
                    move || {
                        let operation_id = clear_id.clone();
                        spawn_trace_library_operation(
                            &clear_exec,
                            format!("clearing icon for trace log `{clear_id}`..."),
                            move || execute_trace_clear_icon(operation_id),
                        );
                    },
                ));
                let delete_trace = trace_action.clone();
                let delete_id = log_id.clone();
                action_row = action_row.child(guarded(
                    &exec,
                    &trace_action.armed_delete,
                    format!("trace-delete:{delete_id}"),
                    [
                        tr(language, "trace.delete"),
                        tr(language, "trace.confirm-delete"),
                    ],
                    !delete_id.trim().is_empty(),
                    move |worker| {
                        let operation_id = delete_id.clone();
                        let detail_trace = delete_trace.clone();
                        let detail_id = delete_id.clone();
                        spawn_desktop_operation(
                            worker,
                            format!("deleting trace log `{delete_id}` permanently..."),
                            move || execute_trace_delete(operation_id),
                            move |_| {
                                clear_trace_detail_if(&detail_trace, &detail_id);
                            },
                        );
                    },
                ));
                for kind in [
                    TraceExportKind::Json,
                    TraceExportKind::Zip,
                    TraceExportKind::Text,
                    TraceExportKind::Html,
                ] {
                    let export_exec = exec_action.clone();
                    let export_trace = trace_action.clone();
                    let export_id = log_id.clone();
                    export_row = export_row.child(trace_action_button(
                        tr(language, kind.label_key()),
                        false,
                        move || {
                            spawn_trace_export_dialog(
                                export_exec.clone(),
                                export_trace.clone(),
                                export_id.clone(),
                                kind,
                            );
                        },
                    ));
                }
            } else {
                action_row = action_row.child(trace_action_button(
                    tr(language, "trace.inspect"),
                    true,
                    || {},
                ));
                export_row = export_row.child(trace_action_button(
                    tr(language, TraceExportKind::Json.label_key()),
                    true,
                    || {},
                ));
            }
            let key = format!("trace:{}", entry.log_id);
            let expanded = exec.as_ref().is_some_and(|worker| {
                let generation = worker.data.with_untracked(|data| data.revision);
                let delete_key = approval_key(generation, &format!("trace-delete:{log_id}"));
                trace_ui.as_ref().is_some_and(|trace| {
                    trace
                        .armed_delete
                        .with_untracked(|armed| armed.as_ref() == Some(&delete_key))
                }) || armed_uninstall
                    .with_untracked(|armed| armed.as_ref() == Some(&approval_key(generation, &key)))
            });
            let pending = trf(language, "trace.uninstall-running", &[&entry.log_id]);
            let id = entry.log_id.clone();
            let uninstall = guarded(
                &exec,
                &armed_uninstall,
                key,
                [
                    tr(language, "action.uninstall-traced"),
                    tr(language, "action.confirm-traced-uninstall"),
                ],
                entry.automatic_records != 0 && !entry.log_id.trim().is_empty(),
                move |worker| {
                    let id = id.clone();
                    spawn_autoruns_operation(worker, pending.clone(), move || {
                        execute_traced_uninstall_log(id)
                    });
                },
            );
            let detail = trf(
                language,
                "traces.records-line",
                &[
                    &entry.log_id,
                    &entry.record_count.to_string(),
                    &entry.automatic_records.to_string(),
                    &entry.review_records.to_string(),
                    &entry.blocked_records.to_string(),
                ],
            );
            let caption = format!("{} · {detail}", entry.display_name);
            let name = match &entry.version {
                Some(v) if !v.trim().is_empty() && !entry.display_name.contains(v) => {
                    format!("{}   {v}", entry.display_name)
                }
                _ => entry.display_name,
            };
            let heading = column()
                .w_full()
                .min_h(168.)
                .justify_center()
                .px(space::PAGE)
                .py(space::SECTION)
                .gap(space::PANEL)
                .child(
                    cluster()
                        .w_full()
                        .min_h(32.)
                        .child(headline(name, 19.).grow().min_w(0.).max_w_percent(100.))
                        .child(title(format!(
                            "{} {}",
                            entry.record_count,
                            copy(language, "records", "Einträge")
                        ))),
                )
                .child(
                    cluster()
                        .w_full()
                        .gap(space::PANEL)
                        .child(
                            note(format!(
                                "{} {}",
                                entry.automatic_records,
                                copy(language, "automatic", "automatisch")
                            ))
                            .text_size(scaled_font(14.)),
                        )
                        .child(
                            note(format!(
                                "{} {}",
                                entry.review_records,
                                copy(language, "review", "prüfen")
                            ))
                            .text_size(scaled_font(14.)),
                        )
                        .child(
                            note(format!(
                                "{} {}",
                                entry.blocked_records,
                                copy(language, "blocked", "blockiert")
                            ))
                            .text_size(scaled_font(14.)),
                        ),
                )
                .child(distribution(&[
                    (entry.automatic_records as u64, c.accent),
                    (entry.review_records as u64, c.lavender),
                    (entry.blocked_records as u64, c.muted),
                ]));
            let controls = column()
                .w_full()
                .px(space::PANEL)
                .pb(space::PANEL)
                .gap(space::RELATED)
                .child(note(detail))
                .child(action_row)
                .child(export_row)
                .child(cluster().child(uninstall));
            event(
                entry.created_epoch_seconds,
                index,
                filtered.len().min(200),
                card().child(disclosure(caption, heading, expanded, controls)),
                language,
            )
        })
        .collect::<Vec<_>>();

    let policy = trf(
        language,
        "traces.counts-note",
        &[&rows.len().to_string(), &filtered.len().to_string()],
    );
    let refresh_button = refresh(&exec, language);
    let key = cluster()
        .gap(space::PANEL)
        .child(legend(copy(language, "Automatic", "Automatisch"), c.accent))
        .child(legend(copy(language, "Review", "Prüfen"), c.lavender))
        .child(legend(copy(language, "Blocked", "Blockiert"), c.muted));
    let captures = timeline(
        copy(
            language,
            "Installation captures",
            "Installationsaufzeichnungen",
        ),
        key,
        rows,
        search,
        language,
        &policy,
    );
    let mut content = stack();
    if let Some(error) = load_error {
        content = content
            .child(note(trf(language, "traces.load-error", &[error])).text_color(rgb(c.danger)));
    }
    if let Some(detail) = trace_ui.as_ref().and_then(trace_detail_panel) {
        content = content.child(detail);
    }
    let active = trace_ui
        .as_ref()
        .is_some_and(|trace| trace.monitor_artifact.lock().unwrap().is_some());
    let tools_title = copy(
        language,
        "Capture, import and export",
        "Aufzeichnen, importieren und exportieren",
    )
    .to_owned();
    let mut operations = column().w_full().child(trace_management_panel(
        exec.clone(),
        trace_ui.clone(),
        language,
    ));
    if let Some(worker) = exec.filter(|_| load_error.is_none()) {
        operations = operations.child(column().px(space::PANEL).pb(space::PANEL).child(
            list_export::controls(worker, list_export::Snapshot::Traces(filtered), language),
        ));
    }
    let management = card().child(disclosure(
        tools_title.clone(),
        cluster()
            .w_full()
            .p(space::PANEL)
            .child(icon("scan-line", c.accent, 20.))
            .child(title(tools_title)),
        active,
        operations,
    ));
    if active {
        content = content.child(management).child(captures);
    } else {
        content = content.child(captures).child(management);
    }
    let heading = copy(language, "Trace Logs", "Installationsprotokolle").to_owned();
    let summary = copy(
        language,
        "Compare files and registry keys recorded during an installation.",
        "Bei einer Installation protokollierte Dateien und Registrierungsschlüssel vergleichen.",
    )
    .to_owned();
    if let Some(trace) = trace_ui {
        page(
            heading,
            summary,
            Some(refresh_button),
            trace.list_scroll,
            content,
        )
    } else {
        component(move |cx| {
            page(
                heading,
                summary,
                Some(refresh_button),
                cx.state(0.),
                content,
            )
        })
    }
}

// Never put interactive controls inside an interactive summary. The action
// group is a sibling; destructive controls stay visible when armed.
pub(super) fn disclosure(
    caption: String,
    heading: View,
    initially_open: bool,
    panel: View,
) -> View {
    component(move |cx| {
        let c = colors();
        let shown = cx.state(initially_open);
        let toggle = shown.clone();
        let expanded = shown.clone();
        let arrow = shown.clone();
        column()
            .w_full()
            .child(
                button()
                    .w_full()
                    .p(0.)
                    .flex_row()
                    .items_center()
                    .rounded(0.)
                    .border(0.)
                    .bg(rgb(c.surface))
                    .hover(move |s| s.bg(rgb(c.hover)))
                    .focus(move |s| s.outline(2., rgb(c.accent)).outline_offset(-2.))
                    .accessible_label(caption)
                    .expanded_when(move || expanded.get())
                    .child(div().grow().flex_basis(0.).min_w(0.).child(heading))
                    .child(div().pr(space::PANEL).child(switch(
                        move || arrow.get(),
                        move |opened, _| {
                            icon(
                                if opened {
                                    "chevron-down"
                                } else {
                                    "chevron-right"
                                },
                                c.secondary,
                                16.,
                            )
                        },
                    )))
                    .on_click(move || {
                        toggle.update(|value| *value = !*value);
                    }),
            )
            .child(panel.reactive_style(move || {
                if shown.get() {
                    Styles::new().flex().flex_col()
                } else {
                    Styles::new().hidden()
                }
            }))
    })
}

fn trace_management_panel(
    exec: Option<Rc<DesktopExec>>,
    trace: Option<TraceUi>,
    language: &str,
) -> View {
    let mut panel = column()
        .w_full()
        .p(space::PANEL)
        .gap(space::RELATED)
        .bg(rgb(colors().surface))
        .child(
            text(tr(language, "trace.monitor-title"))
                .text_size(scaled_font(16.))
                .text_color(rgb(colors().secondary)),
        );
    let Some((exec, trace)) = exec.zip(trace) else {
        return panel.child(
            text(tr(language, "status.worker-offline"))
                .text_size(scaled_font(12.))
                .text_color(rgb(colors().secondary)),
        );
    };
    let monitor_active = trace.monitor_artifact.lock().unwrap().is_some();
    let browse_exec = exec.clone();
    let browse_trace = trace.clone();
    let start_exec = exec.clone();
    let start_trace = trace.clone();
    let cancel_exec = exec.clone();
    let cancel_trace = trace.clone();
    let import_exec = exec.clone();
    let import_trace = trace.clone();
    panel = panel
        .child(
            row()
                .gap(space::RELATED)
                .flex_wrap()
                .items_center()
                .child(
                    text_input(
                        tr(language, "trace.installer-placeholder"),
                        trace.monitor_path.clone(),
                    )
                    .w(392.)
                    .max_w_percent(100.)
                    .text_color(rgb(colors().primary))
                    .bg(rgb(colors().elevated)),
                )
                .child(trace_action_button(
                    tr(language, "trace.browse-installer"),
                    false,
                    move || spawn_trace_installer_dialog(browse_exec.clone(), browse_trace.clone()),
                ))
                .child(trace_action_button(
                    tr(language, "trace.start-monitor"),
                    monitor_active,
                    move || {
                        let installer = start_trace
                            .monitor_path
                            .with_untracked(|value| value.clone());
                        spawn_trace_monitor_operation(&start_exec, &start_trace, installer);
                    },
                ))
                .child(trace_action_button(
                    tr(language, "trace.cancel-monitor"),
                    !monitor_active,
                    move || {
                        let artifact = cancel_trace.monitor_artifact.lock().unwrap().clone();
                        if let Some(artifact) = artifact {
                            spawn_trace_cancel_operation(&cancel_exec, &cancel_trace, artifact);
                        }
                    },
                ))
                .child(trace_action_button(
                    tr(language, "trace.import-archive"),
                    false,
                    move || spawn_trace_import_dialog(import_exec.clone(), import_trace.clone()),
                )),
        )
        .child(
            row()
                .gap(space::RELATED)
                .flex_wrap()
                .items_center()
                .child(
                    text_input(
                        tr(language, "trace.rename-placeholder"),
                        trace.rename_input.clone(),
                    )
                    .w(300.)
                    .max_w_percent(100.)
                    .text_color(rgb(colors().primary))
                    .bg(rgb(colors().elevated)),
                )
                .child(
                    text(tr(language, "trace.rename-note"))
                        .text_size(scaled_font(12.))
                        .text_color(rgb(colors().secondary)),
                ),
        )
        .child(
            text(tr(language, "trace.monitor-note"))
                .text_size(scaled_font(12.))
                .text_color(rgb(colors().secondary)),
        );
    panel
}

fn trace_action_button(label: String, disabled: bool, callback: impl FnMut() + 'static) -> View {
    action(label).disabled(disabled).on_click(callback)
}

fn trace_detail_panel(trace: &TraceUi) -> Option<View> {
    let (log_id, loading, lines, error) = {
        let state = trace.detail_state.lock().unwrap();
        (
            state.log_id.clone(),
            state.loading,
            state.lines.clone(),
            state.error.clone(),
        )
    };
    let log_id = log_id?;
    let mut panel = card()
        .p(space::PANEL)
        .gap(space::TIGHT)
        .bg(rgb(colors().surface))
        .child(
            text(format!("Trace log detail: {log_id}"))
                .text_size(scaled_font(15.))
                .text_color(rgb(colors().secondary)),
        );
    if loading {
        panel = panel.child(
            text("loading validated trace detail...")
                .text_size(scaled_font(12.))
                .text_color(rgb(colors().secondary)),
        );
    }
    if let Some(error) = error {
        panel = panel.child(
            text(format!("trace detail unavailable: {error}"))
                .text_size(scaled_font(12.))
                .text_color(rgb(colors().secondary)),
        );
    }
    if !lines.is_empty() {
        let mut detail_lines = column().w_full().gap(space::TIGHT);
        for line in lines {
            detail_lines = detail_lines.child(
                text(line)
                    .text_size(scaled_font(11.))
                    .text_color(rgb(colors().secondary)),
            );
        }
        panel = panel.child(
            scroll(trace.detail_scroll.clone())
                .w_full()
                .h(260.)
                .scrollbar(true)
                .scrollbar_style(crate::precision::rail())
                .child(detail_lines),
        );
    }
    Some(panel)
}
