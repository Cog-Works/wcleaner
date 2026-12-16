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
    for backup in backups
        .iter()
        .filter(|entry| {
            search.is_empty()
                || entry.backup_id.to_lowercase().contains(search)
                || entry.operation_id.to_lowercase().contains(search)
                || entry.source.to_lowercase().contains(search)
                || entry.verification.to_lowercase().contains(search)
        })
        .take(200)
    {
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
        let details = identity()
            .child(
                cluster()
                    .child(title(backup.source.clone()))
                    .child(integrity),
            )
            .child(mono(
                format!(
                    "{} · {} · {} · {} · {}: {}",
                    backup.backup_id,
                    utc(backup.created_epoch_seconds),
                    backup.kind,
                    backup.detail,
                    copy(language, "Operation", "Vorgang"),
                    backup.operation_id
                ),
                11.,
                c.secondary,
            ));
        let restore = {
            let row = backup.clone();
            let pending = trf(language, "history.restoring", &[&row.backup_id]);
            guarded(
                &exec,
                &armed_restore,
                format!("backup:item:{}", row.backup_id),
                [
                    tr(language, "action.restore-item"),
                    tr(language, "action.confirm-item-restore"),
                ],
                item_available,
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
        rows.push(
            item()
                .when_container(narrow(1024.), |s| s.flex_col().items_start())
                .child(details.when_container(narrow(1024.), |s| s.w_full()))
                .child(cluster().child(restore).child(rollback)),
        );
    }
    let body = stack()
        .child(records(rows, search, language))
        .child(note(tr(language, "backups.rollback-note")));
    page(
        tr(language, "nav.backups"),
        copy(
            language,
            "File and registry snapshots. Restore requires verified integrity.",
            "Datei- und Registrysicherungen. Die Wiederherstellung erfordert eine erfolgreiche Prüfung.",
        ),
        None,
        offset,
        body,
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

pub(crate) fn operation_history_list(
    entries: Rc<Vec<wcleaner_storage::OperationHistoryRecord>>,
    search: &str,
    language: &str,
    offset: Signal<f32>,
) -> View {
    let c = colors();
    let mut rows = Vec::new();
    for entry in entries
        .iter()
        .filter(|entry| {
            search.is_empty()
                || entry.operation_id.to_lowercase().contains(search)
                || entry.module.to_lowercase().contains(search)
                || entry.state.to_lowercase().contains(search)
        })
        .take(200)
    {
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
        let mut info = identity()
            .child(title(entry.operation_id.clone()))
            .child(note(format!(
                "{} · {} · {}",
                entry.module,
                entry.account_scope,
                trf(
                    language,
                    "history.items-word",
                    &[&entry.items.len().to_string()]
                )
            )));
        if !items.is_empty() {
            info = info
                .child(note(format!("{} {states}", tr(language, "history.states"))))
                .child(mono(
                    format!("{} {items}", tr(language, "history.items")),
                    11.,
                    c.secondary,
                ));
        }
        rows.push(
            item().child(info).child(
                cluster()
                    .child(state_badge(language, &entry.state))
                    .child(mono(utc(entry.updated_epoch_seconds), 11., c.secondary)),
            ),
        );
    }
    page(
        copy(language, "Operation History", "Operationsverlauf"),
        trf(language, "history.counts-note", &[&rows.len().to_string()]),
        None,
        offset,
        records(rows, search, language),
    )
}

#[cfg(test)]
mod tests {
    use super::*;
    #[test]
    fn verification_and_operation_identity_are_independent_requirements() {
        let mut row = BackupRow {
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
