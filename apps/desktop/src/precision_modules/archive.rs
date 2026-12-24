use super::*;

// Backup catalog entries with deferred or unknown integrity are inventory only.
// Do not substitute the presence of a hash or its preview for successful verification.
fn restore_available(backup: &BackupRow) -> (bool, bool) {
    let item = backup.verification == "verified"
        && !backup.backup_id.is_empty()
        && backup.backup_id != "unknown";
    let operation = item && !backup.operation_id.is_empty() && backup.operation_id != "unknown";
    (item, operation)
}

pub(crate) fn backup_list(
    backups: Rc<Vec<BackupRow>>,
    search: &str,
    exec: Option<Rc<DesktopExec>>,
    armed_restore: Signal<Option<String>>,
    language: &str,
    offset: Signal<f32>,
) -> View {
    let c = colors();
    let mut rows = Vec::new();
    let shown = backups
        .iter()
        .filter(|entry| {
            search.is_empty()
                || entry.backup_id.to_lowercase().contains(search)
                || entry.operation_id.to_lowercase().contains(search)
                || entry.source.to_lowercase().contains(search)
                || entry.verification.to_lowercase().contains(search)
        })
        .take(200)
        .collect::<Vec<_>>();
    let mut verified = 0;
    for backup in &shown {
        let backup = *backup;
        let (item_available, operation_available) = restore_available(backup);
        let integrity = match backup.verification.as_str() {
            "verified" => active_badge(copy(language, "Verified", "Geprüft"), true),
            "deferred" => badge(
                copy(language, "Not verified", "Ungeprüft"),
                c.caution,
                c.caution_soft,
            ),
            _ => badge(backup.verification.clone(), c.danger, c.danger_soft),
        };
        if item_available {
            verified += 1;
        }
        let details = identity()
            .gap(space::TIGHT)
            .child(note(format!(
                "{}   ·   {}: {}",
                backup.backup_id,
                copy(language, "Operation", "Vorgang"),
                backup.operation_id
            )))
            .child(
                note(format!("{}   ·   {}", backup.kind, backup.detail))
                    .text_size(scaled_font(14.)),
            );
        let restore = {
            let row = backup.clone();
            let pending = trf(language, "history.restoring", &[&row.backup_id]);
            guarded_control(
                &exec,
                &armed_restore,
                format!("backup:item:{}", row.backup_id),
                [
                    tr(language, "action.restore-item"),
                    tr(language, "action.confirm-item-restore"),
                ],
                item_available,
                |label, armed| {
                    if armed {
                        confirm(label, true)
                    } else {
                        icon_action("archive-restore", label, false)
                    }
                },
                move |exec| {
                    let row = row.clone();
                    spawn_autoruns_operation(exec, pending.clone(), move || {
                        execute_backup_restore(row)
                    });
                },
            )
        };
        let rollback = {
            let row = backup.clone();
            let pending = trf(language, "backup.restoring-operation", &[&row.operation_id]);
            guarded(
                &exec,
                &armed_restore,
                format!("backup:operation:{}", row.operation_id),
                [
                    tr(language, "action.restore-operation"),
                    tr(language, "action.confirm-operation-restore"),
                ],
                operation_available,
                move |exec| {
                    let row = row.clone();
                    spawn_autoruns_operation(exec, pending.clone(), move || {
                        execute_backup_operation_rollback(row)
                    });
                },
            )
        };
        let item = card()
            .min_h(168.)
            .justify_center()
            .px(space::PAGE)
            .py(space::SECTION)
            .gap(space::PANEL)
            .child(
                cluster()
                    .w_full()
                    .min_h(32.)
                    .child(
                        headline(backup.source.clone(), 19.)
                            .min_w(0.)
                            .grow()
                            .max_w_percent(100.),
                    )
                    .child(integrity),
            )
            .child(
                row()
                    .w_full()
                    .items_center()
                    .gap(space::PANEL)
                    .when_container(narrow(1120.), |s| s.flex_col().items_start())
                    .child(details.when_container(narrow(1120.), |s| s.w_full()))
                    .child(cluster().child(restore).child(rollback)),
            );
        rows.push(event(
            backup.created_epoch_seconds,
            rows.len(),
            shown.len(),
            item,
            language,
        ));
    }
    let key = if verified == 0 {
        note(copy(
            language,
            "Verified backups only",
            "Nur geprüfte Sicherungen",
        ))
    } else {
        note(format!(
            "{verified} {}",
            copy(language, "verified", "geprüft")
        ))
    };
    page(
        copy(
            language,
            "Restore selected files or registry keys from verified local backups.",
            "Ausgewählte Dateien oder Registrierungsschlüssel aus geprüften lokalen Sicherungen wiederherstellen.",
        ),
        None,
        offset,
        timeline(
            copy(language, "Recovery points", "Wiederherstellungspunkte"),
            key,
            rows,
            search,
            language,
            &tr(language, "backups.rollback-note"),
        ),
    )
}

fn state_badge(language: &str, state: &str) -> View {
    let c = colors();
    let label = localized_state(language, state);
    match state {
        "completed" => active_badge(label, true),
        "failed" | "interrupted" => badge(label, c.danger, c.danger_soft),
        "running" | "pending" => badge(label, c.accent, c.accent_soft),
        _ => active_badge(label, false),
    }
}

/// What was done, for the heading. The operation's id is in its details.
fn operation_name(module: &str, language: &str) -> Option<&'static str> {
    Some(match module {
        "programs" | "hunter" => copy(language, "Uninstall", "Deinstallation"),
        "junk-files" => copy(language, "Junk cleanup", "Bereinigung unnötiger Dateien"),
        "browser-cleaner" => copy(language, "Browser cleanup", "Browserbereinigung"),
        "windows-apps" => copy(language, "Windows app removal", "Windows-App entfernt"),
        "browser-extensions" => copy(language, "Extension removal", "Erweiterung entfernt"),
        "autoruns" => copy(language, "Startup change", "Autostart geändert"),
        _ => return None,
    })
}

pub(crate) fn operation_history_list(
    entries: Rc<Vec<wcleaner_storage::OperationHistoryRecord>>,
    load_error: Option<String>,
    search: &str,
    language: &str,
    offset: Signal<f32>,
) -> View {
    let c = colors();
    let mut rows = Vec::new();
    let shown = entries
        .iter()
        .filter(|entry| {
            search.is_empty()
                || entry.operation_id.to_lowercase().contains(search)
                || entry.module.to_lowercase().contains(search)
                || entry.state.to_lowercase().contains(search)
        })
        .take(200)
        .collect::<Vec<_>>();
    for entry in &shown {
        let mut state_counts = BTreeMap::new();
        for entry_item in &entry.items {
            *state_counts
                .entry(entry_item.state.as_str())
                .or_insert(0usize) += 1;
        }
        let states = state_counts
            .iter()
            .map(|(state, count)| format!("{}: {count}", localized_state(language, state)))
            .collect::<Vec<_>>()
            .join(" · ");
        let items = entry
            .items
            .iter()
            .take(8)
            .map(|entry_item| {
                let id: String = entry_item.item_key.chars().take(12).collect();
                format!("{id} [{}]", localized_state(language, &entry_item.state))
            })
            .collect::<Vec<_>>()
            .join(" · ");
        let module = match entry.module.as_str() {
            "DesktopUninstall" | "ForcedRemoval" => "programs",
            "HunterMode" => "hunter",
            "WindowsApps" => "windows-apps",
            "BrowserExtensions" => "browser-extensions",
            "TracedPrograms" => "trace-logs",
            "Autoruns" => "autoruns",
            "JunkFiles" => "junk-files",
            "BrowserHistory" => "browser-cleaner",
            "WindowsTools" | "windows_tools" | "Windows Tools" => "windows-tools",
            other => other,
        };
        // The tool journal records a successful *launch*, not the result of a
        // separate utility's system operation. Avoid implying a repair succeeded.
        let launched =
            module == "windows-tools" && matches!(entry.state.as_str(), "completed" | "launched");
        let status = if launched {
            active_badge(copy(language, "Launched", "Gestartet"), true)
        } else {
            state_badge(language, &entry.state)
        };
        let module_name = localized_module_label(module, language);
        let deed =
            operation_name(module, language).map_or_else(|| module_name.clone(), str::to_owned);
        let summary = if launched {
            copy(
                language,
                "Process started; result not monitored.",
                "Prozess gestartet, Ergebnis nicht überwacht.",
            )
            .to_owned()
        } else {
            let count = entry.items.len();
            let items = if count == 1 {
                copy(language, "1 item", "1 Element").to_owned()
            } else {
                trf(language, "history.items-word", &[&count.to_string()])
            };
            let scope = match entry.account_scope.as_str() {
                "CurrentUser" => copy(language, "Your account", "Ihr Konto"),
                "Machine" | "AllUsers" => copy(language, "All users", "Alle Benutzer"),
                other => other,
            };
            format!("{scope}   ·   {items}")
        };
        let heading = column()
            .w_full()
            .min_h(132.)
            .justify_center()
            .gap(space::PANEL)
            .px(space::PAGE)
            .py(space::SECTION)
            .child(
                cluster()
                    .w_full()
                    .min_h(32.)
                    .child(
                        headline(deed.clone(), 19.)
                            .grow()
                            .min_w(0.)
                            .max_w_percent(100.),
                    )
                    .child(status),
            )
            .child(
                cluster()
                    .w_full()
                    .gap(space::GROUP)
                    .child(
                        note(module_name.clone())
                            .text_size(scaled_font(14.))
                            .font_weight(500)
                            .text_color(rgb(c.peach)),
                    )
                    .child(div().size(1., 14.).bg(rgb(c.border)))
                    .child(note(summary).text_size(scaled_font(14.))),
            );
        let mut details = column()
            .w_full()
            .px(space::PAGE)
            .pb(space::SECTION)
            .gap(space::RELATED)
            .child(mono(entry.operation_id.clone(), 12., c.secondary))
            .child(note(format!(
                "{}   ·   {}   ·   {}",
                entry.module,
                entry.account_scope,
                localized_state(language, &entry.state)
            )));
        if module == "junk-files"
            && let Some(reason) =
                crate::precision_cleanup::failure_detail(&entry.operation_id, &entry.items)
        {
            details = details.child(note(reason).text_color(rgb(c.danger)));
        }
        if !items.is_empty() {
            details = details
                .child(note(format!("{} {states}", tr(language, "history.states"))))
                .child(mono(
                    format!("{} {items}", tr(language, "history.items")),
                    12.,
                    c.secondary,
                ));
        }
        let caption = format!(
            "{deed} · {} · {}",
            entry.operation_id,
            if launched {
                copy(language, "Launched", "Gestartet").to_owned()
            } else {
                localized_state(language, &entry.state)
            }
        );
        let journal = card().child(trace::disclosure(caption, heading, false, details));
        rows.push(event(
            entry.updated_epoch_seconds,
            rows.len(),
            shown.len(),
            journal,
            language,
        ));
    }
    let policy = trf(language, "history.counts-note", &[&rows.len().to_string()]);
    let entries = timeline(
        copy(language, "Recent activity", "Letzte Aktivitäten"),
        seal(
            copy(language, "Read only", "Schreibgeschützt"),
            "lock-keyhole",
            c.secondary,
            c.elevated,
        ),
        rows,
        search,
        language,
        &policy,
    );
    let content = if let Some(error) = load_error {
        column()
            .w_full()
            .gap(space::RELATED)
            .child(
                note(format!(
                    "Operation history unavailable: {error}. The journal was not treated as empty."
                ))
                .text_color(rgb(c.danger)),
            )
            .child(entries)
    } else {
        entries
    };
    page(
        copy(
            language,
            "Read the local journal without changing any stored records.",
            "Lokalen Verlauf ansehen, ohne gespeicherte Einträge zu ändern.",
        ),
        None,
        offset,
        content,
    )
}

#[cfg(test)]
mod tests {
    use super::*;
    #[test]
    fn verification_and_operation_identity_are_independent_requirements() {
        let mut row = BackupRow {
            vault: std::path::PathBuf::from(r"C:\Fixture\Vault"),
            source: "test".into(),
            detail: String::new(),
            kind: "file",
            backup_id: "item".into(),
            operation_id: "operation".into(),
            created_epoch_seconds: 1,
            verification: "deferred".into(),
        };
        for state in ["deferred", "", "corrupt catalog entry", "unverified"] {
            row.verification = state.into();
            assert_eq!(restore_available(&row), (false, false));
        }
        row.verification = "verified".into();
        assert_eq!(restore_available(&row), (true, true));
        row.operation_id = "unknown".into();
        assert_eq!(restore_available(&row), (true, false));
        row.backup_id.clear();
        assert_eq!(restore_available(&row), (false, false));
    }
}
