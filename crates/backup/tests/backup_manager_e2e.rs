use std::fs;
use std::path::{Path, PathBuf};

use wcleaner_backup::manager::{
    RollbackAssessmentStatus, RollbackJournalState, active_recovery_backup_ids,
    execute_operation_rollback, inspect_operation_rollback, purge_backups_older_than,
};
use wcleaner_backup::{
    BackupManifest, DiskSpaceProbe, backup_file_copy, quarantine_path, read_file_copy_backup,
    verify_backup,
};
use wcleaner_core::{AccountScope, CleanupTarget, Module, OperationPlan, ScanIntensity};
use wcleaner_storage::{OperationItemState, OperationState, ReadOnlyStore, Store};

struct AllowSpace;

impl DiskSpaceProbe for AllowSpace {
    fn ensure_free_space(&self, _vault: &Path, _required_bytes: u64) -> Result<(), String> {
        Ok(())
    }
}

fn file_target(path: &Path) -> CleanupTarget {
    CleanupTarget::File {
        path: path.display().to_string(),
    }
}

fn cleanup_target(path: &Path) -> CleanupTarget {
    if path.is_dir() {
        CleanupTarget::Directory {
            path: path.display().to_string(),
        }
    } else {
        file_target(path)
    }
}

fn install_target() -> CleanupTarget {
    CleanupTarget::InstallEntry {
        stable_id: "fixture-stable-id".into(),
        expected_identity_sha256: "fixture-identity".into(),
        approved_unsigned_sha256: None,
    }
}

fn record_file_cleanup_operation(
    database: &Path,
    vault: &Path,
    operation_id: &str,
    files: &[PathBuf],
    backup_epoch_seconds: u64,
    complete_operation: bool,
) -> Vec<BackupManifest> {
    let mut targets = vec![install_target()];
    targets.extend(files.iter().map(|path| cleanup_target(path)));
    let plan = OperationPlan {
        id: operation_id.into(),
        module: Module::DesktopUninstall,
        account_scope: AccountScope::CurrentUser,
        scan_intensity: Some(ScanIntensity::Safe),
        targets: targets.clone(),
        requested_by_sid: "fixture-user".into(),
        created_epoch_seconds: 1,
    };
    let mut store = Store::open(database).unwrap();
    store
        .record_operation(&plan, OperationState::Running, 2)
        .unwrap();
    store
        .record_item_checkpoint(
            operation_id,
            &targets[0],
            OperationItemState::InProgress,
            &serde_json::json!({}),
            3,
        )
        .unwrap();
    store
        .record_item_checkpoint(
            operation_id,
            &targets[0],
            OperationItemState::Completed,
            &serde_json::json!({"vendor_uninstall": "completed", "recoverable": false}),
            4,
        )
        .unwrap();
    let mut manifests = Vec::new();
    for (index, (target, path)) in targets[1..].iter().zip(files).enumerate() {
        store
            .record_item_checkpoint(
                operation_id,
                target,
                OperationItemState::InProgress,
                &serde_json::json!({}),
                backup_epoch_seconds + index as u64,
            )
            .unwrap();
        let manifest = quarantine_path(
            path,
            vault,
            operation_id,
            target,
            backup_epoch_seconds + index as u64,
            &AllowSpace,
        )
        .unwrap();
        store
            .record_item_checkpoint(
                operation_id,
                target,
                OperationItemState::Completed,
                &serde_json::to_value(&manifest).unwrap(),
                backup_epoch_seconds + index as u64 + 1,
            )
            .unwrap();
        manifests.push(manifest);
    }
    if complete_operation {
        store
            .update_operation_state(
                operation_id,
                OperationState::Completed,
                &serde_json::json!({"completed_items": files.len() + 1}),
                backup_epoch_seconds + files.len() as u64 + 2,
            )
            .unwrap();
    }
    manifests
}

fn rollback_preview(
    database: &Path,
    vault: &Path,
    operation_id: &str,
) -> wcleaner_backup::manager::OperationRollbackPreview {
    let store = ReadOnlyStore::open_existing(database).unwrap();
    inspect_operation_rollback(&store, vault, operation_id, None, &UnusedRegistry).unwrap()
}

struct UnusedRegistry;

impl wcleaner_backup::registry::RegistryBackupIo for UnusedRegistry {
    fn machine_fingerprint(&self) -> String {
        "unused-registry".into()
    }

    fn key_exists(
        &self,
        _view: &wcleaner_core::RegistryView,
        key_path: &str,
    ) -> Result<bool, String> {
        panic!("unexpected registry probe for {key_path}")
    }

    fn snapshot_key(
        &self,
        _view: &wcleaner_core::RegistryView,
        key_path: &str,
    ) -> Result<wcleaner_backup::registry::RegistryKeySnapshot, String> {
        panic!("unexpected registry snapshot for {key_path}")
    }

    fn restore_key(
        &mut self,
        _snapshot: &wcleaner_backup::registry::RegistryKeySnapshot,
    ) -> Result<(), String> {
        panic!("unexpected registry restore")
    }
}

#[test]
fn e2e_restore_subset_then_remainder_after_restart_reports_conflicts_and_vendor_limits() {
    let temp = tempfile::tempdir().unwrap();
    let database = temp.path().join("history.db");
    let vault = temp.path().join("vault");
    let first = temp.path().join("first leftover.txt");
    let second = temp.path().join("second leftover.txt");
    let third_dir = temp.path().join("third leftover dir");
    fs::write(&first, "first original").unwrap();
    fs::write(&second, "second original").unwrap();
    fs::create_dir_all(third_dir.join("nested")).unwrap();
    fs::write(third_dir.join("nested").join("third.txt"), "third original").unwrap();
    let operation_id = "op-backup-manager-e2e";
    let files = vec![first.clone(), second.clone(), third_dir.clone()];
    let manifests =
        record_file_cleanup_operation(&database, &vault, operation_id, &files, 20, true);
    assert!(!first.exists());
    assert!(!second.exists());
    assert!(!third_dir.exists());

    let initial = rollback_preview(&database, &vault, operation_id);
    assert_eq!(initial.backups.len(), 3);
    assert_eq!(initial.vendor_changes.len(), 1);
    assert!(!initial.vendor_changes_reversible);
    assert!(
        initial
            .vendor_reinstall_limit
            .contains("does not reinstall")
    );
    assert_eq!(initial.pending_backup_ids.len(), 3);
    assert!(initial.conflicted_backup_ids.is_empty());

    let first_id = manifests[0].backup_id.clone();
    let second_id = manifests[1].backup_id.clone();
    let third_id = manifests[2].backup_id.clone();
    {
        let mut store = Store::open(&database).unwrap();
        let error = execute_operation_rollback(
            &mut store,
            &vault,
            operation_id,
            Some(&["unknown-backup-selection".into()]),
            None,
            &mut UnusedRegistry,
            90,
        )
        .unwrap_err();
        assert!(matches!(
            error,
            wcleaner_backup::manager::BackupManagerError::UnknownBackupSelection { .. }
        ));
    }
    assert!(!first.exists());
    {
        let mut store = Store::open(&database).unwrap();
        let report = execute_operation_rollback(
            &mut store,
            &vault,
            operation_id,
            Some(std::slice::from_ref(&first_id)),
            None,
            &mut UnusedRegistry,
            100,
        )
        .unwrap();
        assert_eq!(report.restored_backup_ids, vec![first_id.clone()]);
        assert!(!report.rollback_complete);
        assert!(report.errors.is_empty());
    }
    assert_eq!(fs::read_to_string(&first).unwrap(), "first original");
    assert!(!second.exists());
    assert!(!third_dir.exists());

    fs::write(&first, "user edited the restored first file").unwrap();
    fs::write(&second, "vendor reinstall created this file").unwrap();

    let restarted = rollback_preview(&database, &vault, operation_id);
    let first_row = restarted
        .backups
        .iter()
        .find(|backup| backup.backup_id == first_id)
        .unwrap();
    assert_eq!(first_row.journal_state, RollbackJournalState::Completed);
    assert_eq!(
        first_row.assessment,
        RollbackAssessmentStatus::AlreadyRestored
    );
    let second_row = restarted
        .backups
        .iter()
        .find(|backup| backup.backup_id == second_id)
        .unwrap();
    assert_eq!(second_row.assessment, RollbackAssessmentStatus::Conflicted);
    assert_eq!(second_row.conflicts, vec![second.display().to_string()]);
    assert_eq!(restarted.selected_backup_ids.len(), 2);

    {
        let mut store = Store::open(&database).unwrap();
        let report = execute_operation_rollback(
            &mut store,
            &vault,
            operation_id,
            None,
            None,
            &mut UnusedRegistry,
            200,
        )
        .unwrap();
        assert!(report.restored_backup_ids.contains(&third_id));
        assert!(!report.restored_backup_ids.contains(&first_id));
        assert!(!report.restored_backup_ids.contains(&second_id));
        assert_eq!(report.conflicted.len(), 1);
        assert_eq!(report.conflicted[0].backup_id, second_id);
        assert!(report.remaining_backup_ids.contains(&second_id));
        assert!(!report.rollback_complete);
    }
    assert_eq!(
        fs::read_to_string(&first).unwrap(),
        "user edited the restored first file"
    );
    assert_eq!(
        fs::read_to_string(&second).unwrap(),
        "vendor reinstall created this file"
    );
    assert_eq!(
        fs::read_to_string(third_dir.join("nested").join("third.txt")).unwrap(),
        "third original"
    );

    fs::remove_file(&second).unwrap();
    {
        let mut store = Store::open(&database).unwrap();
        let report = execute_operation_rollback(
            &mut store,
            &vault,
            operation_id,
            None,
            None,
            &mut UnusedRegistry,
            300,
        )
        .unwrap();
        assert_eq!(report.restored_backup_ids, vec![second_id.clone()]);
        assert!(report.rollback_complete);
        assert!(report.remaining_backup_ids.is_empty());
    }
    assert_eq!(fs::read_to_string(&second).unwrap(), "second original");
    verify_backup(&vault, &first_id).unwrap();
    verify_backup(&vault, &second_id).unwrap();
    verify_backup(&vault, &third_id).unwrap();

    let final_preview = rollback_preview(&database, &vault, operation_id);
    assert_eq!(final_preview.pending_backup_ids, Vec::<String>::new());
    assert_eq!(final_preview.already_restored_backup_ids.len(), 3);
    assert!(final_preview.selected_backup_ids.is_empty());
}

#[derive(Default)]
struct SyntheticRegistry {
    fingerprint: String,
    account: String,
    keys: std::collections::BTreeMap<
        (String, String),
        wcleaner_backup::registry::RegistryKeySnapshot,
    >,
}

impl SyntheticRegistry {
    fn new(fingerprint: &str) -> Self {
        Self::with_account(fingerprint, r"FIXTURE\user")
    }

    fn with_account(fingerprint: &str, account: &str) -> Self {
        Self {
            fingerprint: fingerprint.into(),
            account: account.into(),
            keys: std::collections::BTreeMap::new(),
        }
    }

    fn key_id(view: &wcleaner_core::RegistryView, key_path: &str) -> (String, String) {
        let view = match view {
            wcleaner_core::RegistryView::X64 => "x64",
            wcleaner_core::RegistryView::X86 => "x86",
        };
        (view.into(), key_path.to_ascii_lowercase())
    }

    fn insert(&mut self, snapshot: wcleaner_backup::registry::RegistryKeySnapshot) {
        let id = Self::key_id(&snapshot.view, &snapshot.key_path);
        self.keys.insert(id, snapshot);
    }

    fn remove_key(&mut self, view: &wcleaner_core::RegistryView, key_path: &str) {
        self.keys.remove(&Self::key_id(view, key_path));
    }

    fn remove_value(&mut self, view: &wcleaner_core::RegistryView, key_path: &str, name: &str) {
        if let Some(key) = self.keys.get_mut(&Self::key_id(view, key_path)) {
            key.values
                .retain(|value| !value.name.eq_ignore_ascii_case(name));
        }
    }

    fn value(
        &self,
        view: &wcleaner_core::RegistryView,
        key_path: &str,
        name: &str,
    ) -> Option<wcleaner_backup::registry::RegistryValueData> {
        self.keys
            .get(&Self::key_id(view, key_path))
            .and_then(|key| {
                key.values
                    .iter()
                    .find(|value| value.name.eq_ignore_ascii_case(name))
                    .map(|value| value.data.clone())
            })
    }
}

impl wcleaner_backup::registry::RegistryBackupIo for SyntheticRegistry {
    fn machine_fingerprint(&self) -> String {
        self.fingerprint.clone()
    }

    fn account_identity(&self) -> Option<String> {
        Some(self.account.clone())
    }

    fn key_exists(
        &self,
        view: &wcleaner_core::RegistryView,
        key_path: &str,
    ) -> Result<bool, String> {
        Ok(self.keys.contains_key(&Self::key_id(view, key_path)))
    }

    fn snapshot_key(
        &self,
        view: &wcleaner_core::RegistryView,
        key_path: &str,
    ) -> Result<wcleaner_backup::registry::RegistryKeySnapshot, String> {
        self.keys
            .get(&Self::key_id(view, key_path))
            .cloned()
            .ok_or_else(|| format!("synthetic key is absent: {key_path}"))
    }

    fn restore_key(
        &mut self,
        snapshot: &wcleaner_backup::registry::RegistryKeySnapshot,
    ) -> Result<(), String> {
        self.insert(snapshot.clone());
        Ok(())
    }

    fn restore_selected_values(
        &mut self,
        snapshot: &wcleaner_backup::registry::RegistryKeySnapshot,
        value_names: &[String],
    ) -> Result<(), String> {
        let id = Self::key_id(&snapshot.view, &snapshot.key_path);
        let entry =
            self.keys
                .entry(id)
                .or_insert_with(|| wcleaner_backup::registry::RegistryKeySnapshot {
                    key_path: snapshot.key_path.clone(),
                    view: snapshot.view.clone(),
                    security_descriptor_sddl: snapshot.security_descriptor_sddl.clone(),
                    values: Vec::new(),
                    subkeys: std::collections::BTreeMap::new(),
                });
        for name in value_names {
            entry
                .values
                .retain(|value| !value.name.eq_ignore_ascii_case(name));
            if let Some(value) = snapshot
                .values
                .iter()
                .find(|value| value.name.eq_ignore_ascii_case(name))
            {
                entry.values.push(value.clone());
            }
        }
        entry
            .values
            .sort_by_key(|value| value.name.to_ascii_lowercase());
        Ok(())
    }
}

fn registry_value_data(value: &str) -> wcleaner_backup::registry::RegistryValueData {
    wcleaner_backup::registry::RegistryValueData::String(value.into())
}

#[test]
fn e2e_selective_registry_subset_then_remainder_reports_reinstall_conflicts() {
    use wcleaner_backup::registry::{
        RegistryBackupContext, RegistryBackupIo, RegistryKeySnapshot, RegistryValueSnapshot,
        backup_registry_values,
    };
    use wcleaner_core::RegistryView;

    let temp = tempfile::tempdir().unwrap();
    let database = temp.path().join("history.db");
    let vault = temp.path().join("vault");
    let operation_id = "op-registry-rollback-e2e";
    let key_path = r"HKCU\Software\WCleanerFixture\App";
    let view = RegistryView::X64;
    let mut registry = SyntheticRegistry::new("fixture-machine");
    registry.insert(RegistryKeySnapshot {
        key_path: key_path.into(),
        view: view.clone(),
        security_descriptor_sddl: None,
        values: vec![
            RegistryValueSnapshot {
                name: "One".into(),
                data: registry_value_data("original-one"),
            },
            RegistryValueSnapshot {
                name: "Two".into(),
                data: registry_value_data("original-two"),
            },
            RegistryValueSnapshot {
                name: "Sibling".into(),
                data: registry_value_data("must-survive"),
            },
        ],
        subkeys: std::collections::BTreeMap::new(),
    });

    let targets = vec![
        CleanupTarget::RegistryValue {
            key_path: key_path.into(),
            value_name: "One".into(),
            view: view.clone(),
        },
        CleanupTarget::RegistryValue {
            key_path: key_path.into(),
            value_name: "Two".into(),
            view: view.clone(),
        },
    ];
    let plan = OperationPlan {
        id: operation_id.into(),
        module: Module::DesktopUninstall,
        account_scope: AccountScope::CurrentUser,
        scan_intensity: Some(ScanIntensity::Safe),
        targets: targets.clone(),
        requested_by_sid: "fixture-user".into(),
        created_epoch_seconds: 1,
    };
    let mut backup_ids = Vec::new();
    {
        let mut store = Store::open(&database).unwrap();
        store
            .record_operation(&plan, OperationState::Running, 2)
            .unwrap();
        for (index, target) in targets.iter().enumerate() {
            let CleanupTarget::RegistryValue { value_name, .. } = target else {
                panic!("registry test target shape mismatch")
            };
            store
                .record_item_checkpoint(
                    operation_id,
                    target,
                    OperationItemState::InProgress,
                    &serde_json::json!({}),
                    10 + index as u64,
                )
                .unwrap();
            let manifest = backup_registry_values(
                &registry,
                &view,
                key_path,
                std::slice::from_ref(value_name),
                RegistryBackupContext {
                    vault: &vault,
                    operation_id,
                    now_epoch_seconds: 20 + index as u64,
                    disk_space_probe: &AllowSpace,
                },
            )
            .unwrap();
            registry.remove_value(&view, key_path, value_name);
            store
                .record_item_checkpoint(
                    operation_id,
                    target,
                    OperationItemState::Completed,
                    &serde_json::json!({"registry_backup_id": manifest.backup_id}),
                    30 + index as u64,
                )
                .unwrap();
            backup_ids.push(manifest.backup_id);
        }
        store
            .update_operation_state(
                operation_id,
                OperationState::Completed,
                &serde_json::json!({"completed_items": 2}),
                40,
            )
            .unwrap();
    }

    let preview_store = ReadOnlyStore::open_existing(&database).unwrap();
    let initial =
        inspect_operation_rollback(&preview_store, &vault, operation_id, None, &registry).unwrap();
    assert_eq!(initial.backups.len(), 2);
    assert_eq!(initial.pending_backup_ids.len(), 2);
    assert!(
        initial
            .backups
            .iter()
            .all(|backup| backup.item_key.is_some())
    );
    assert!(initial.vendor_changes.is_empty());

    let mut wrong_account =
        SyntheticRegistry::with_account("fixture-machine", r"FIXTURE\other-user");
    let denied =
        inspect_operation_rollback(&preview_store, &vault, operation_id, None, &wrong_account)
            .unwrap();
    assert_eq!(denied.unavailable_backup_ids.len(), 2);
    assert!(
        denied
            .backups
            .iter()
            .all(|backup| backup.assessment == RollbackAssessmentStatus::Unavailable)
    );
    assert!(
        denied.backups[0]
            .detail
            .as_deref()
            .is_some_and(|detail| detail.contains("not current account"))
    );
    drop(preview_store);

    {
        let mut store = Store::open(&database).unwrap();
        let denied_report = execute_operation_rollback(
            &mut store,
            &vault,
            operation_id,
            None,
            None,
            &mut wrong_account,
            90,
        )
        .unwrap();
        assert!(denied_report.restored_backup_ids.is_empty());
        assert_eq!(denied_report.skipped_unavailable_backup_ids.len(), 2);
        assert!(
            denied_report
                .skipped_unavailable_backup_ids
                .iter()
                .all(|backup_id| backup_ids.contains(backup_id))
        );
        assert_eq!(denied_report.journal_evidence_written, 2);
        assert!(!denied_report.rollback_complete);
    }
    let readonly = ReadOnlyStore::open_existing(&database).unwrap();
    let active_ids = active_recovery_backup_ids(&readonly).unwrap();
    assert!(
        backup_ids
            .iter()
            .all(|backup_id| active_ids.contains(backup_id)),
        "unavailable rollback attempts must remain protected for later review or retry"
    );
    drop(readonly);

    {
        let mut store = Store::open(&database).unwrap();
        let report = execute_operation_rollback(
            &mut store,
            &vault,
            operation_id,
            Some(&[backup_ids[0].clone()]),
            None,
            &mut registry,
            100,
        )
        .unwrap();
        assert_eq!(report.restored_backup_ids, vec![backup_ids[0].clone()]);
        assert!(!report.rollback_complete);
    }
    assert_eq!(
        registry.value(&view, key_path, "One"),
        Some(registry_value_data("original-one"))
    );
    assert_eq!(registry.value(&view, key_path, "Two"), None);
    assert_eq!(
        registry.value(&view, key_path, "Sibling"),
        Some(registry_value_data("must-survive"))
    );

    registry
        .restore_selected_values(
            &RegistryKeySnapshot {
                key_path: key_path.into(),
                view: view.clone(),
                security_descriptor_sddl: None,
                values: vec![RegistryValueSnapshot {
                    name: "Two".into(),
                    data: registry_value_data("vendor reinstall"),
                }],
                subkeys: std::collections::BTreeMap::new(),
            },
            &["Two".into()],
        )
        .unwrap();
    let preview_store = ReadOnlyStore::open_existing(&database).unwrap();
    let restarted =
        inspect_operation_rollback(&preview_store, &vault, operation_id, None, &registry).unwrap();
    assert_eq!(restarted.conflicted_backup_ids, vec![backup_ids[1].clone()]);
    assert_eq!(
        restarted.backups[1].conflicts,
        vec![format!("{key_path}::Two")]
    );
    drop(preview_store);

    {
        let mut store = Store::open(&database).unwrap();
        let report = execute_operation_rollback(
            &mut store,
            &vault,
            operation_id,
            None,
            None,
            &mut registry,
            200,
        )
        .unwrap();
        assert!(report.restored_backup_ids.is_empty());
        assert_eq!(report.conflicted.len(), 1);
        assert!(!report.rollback_complete);
    }
    assert_eq!(
        registry.value(&view, key_path, "Two"),
        Some(registry_value_data("vendor reinstall"))
    );

    registry.remove_value(&view, key_path, "Two");
    {
        let mut store = Store::open(&database).unwrap();
        let report = execute_operation_rollback(
            &mut store,
            &vault,
            operation_id,
            None,
            None,
            &mut registry,
            300,
        )
        .unwrap();
        assert_eq!(report.restored_backup_ids, vec![backup_ids[1].clone()]);
        assert!(report.rollback_complete);
    }
    assert_eq!(
        registry.value(&view, key_path, "Two"),
        Some(registry_value_data("original-two"))
    );
    assert_eq!(
        registry.value(&view, key_path, "Sibling"),
        Some(registry_value_data("must-survive"))
    );
}

#[test]
fn e2e_active_recovery_backup_survives_age_purge_until_operation_finishes() {
    let temp = tempfile::tempdir().unwrap();
    let database = temp.path().join("history.db");
    let vault = temp.path().join("vault");
    let active_file = temp.path().join("active.txt");
    let inactive_file = temp.path().join("inactive.txt");
    fs::write(&active_file, "active recovery payload").unwrap();
    fs::write(&inactive_file, "inactive payload").unwrap();
    let active = record_file_cleanup_operation(
        &database,
        &vault,
        "op-active-retention",
        std::slice::from_ref(&active_file),
        10,
        false,
    )
    .remove(0);
    let inactive = quarantine_path(
        &inactive_file,
        &vault,
        "op-inactive-retention",
        &file_target(&inactive_file),
        10,
        &AllowSpace,
    )
    .unwrap();
    let copy_source = temp.path().join("copy-source.sqlite");
    fs::write(&copy_source, "copy payload").unwrap();
    let copy = backup_file_copy(
        &copy_source,
        &vault,
        "op-active-retention",
        &file_target(&copy_source),
        10,
    )
    .unwrap();
    let interrupted_file = temp.path().join("interrupted-rollback.txt");
    fs::write(&interrupted_file, "interrupted rollback payload").unwrap();
    let interrupted = record_file_cleanup_operation(
        &database,
        &vault,
        "op-interrupted-rollback-retention",
        std::slice::from_ref(&interrupted_file),
        10,
        true,
    )
    .remove(0);
    {
        let mut store = Store::open(&database).unwrap();
        store
            .record_operation_evidence(
                "op-active-retention",
                "retention-fixture",
                &serde_json::json!({"file_backup_ids": [copy.backup_id]}),
                20,
            )
            .unwrap();
        for (event, at) in [("started", 30), ("failed", 40), ("conflicted", 50)] {
            store
                .record_operation_evidence(
                    "op-interrupted-rollback-retention",
                    "backup-rollback",
                    &serde_json::json!({
                        "format_version": 1,
                        "event": event,
                        "operation_id": "op-interrupted-rollback-retention",
                        "backup_id": interrupted.backup_id,
                        "backup_kind": "file",
                        "detail": null,
                        "created_epoch_seconds": at
                    }),
                    at,
                )
                .unwrap();
            drop(store);
            let readonly = ReadOnlyStore::open_existing(&database).unwrap();
            assert!(
                active_recovery_backup_ids(&readonly)
                    .unwrap()
                    .contains(&interrupted.backup_id),
                "{event} rollback evidence must keep the incomplete recovery backup active"
            );
            drop(readonly);
            store = Store::open(&database).unwrap();
        }
    }

    let copy_preview = rollback_preview(&database, &vault, "op-active-retention");
    assert_eq!(
        copy_preview.file_copy_backup_ids_excluded,
        vec![copy.backup_id.clone()]
    );
    assert!(copy_preview.missing_backup_ids.is_empty());

    let readonly = ReadOnlyStore::open_existing(&database).unwrap();
    let active_ids = active_recovery_backup_ids(&readonly).unwrap();
    assert!(active_ids.contains(&active.backup_id));
    assert!(active_ids.contains(&copy.backup_id));
    assert!(active_ids.contains(&interrupted.backup_id));
    assert!(!active_ids.contains(&inactive.backup_id));

    let report = purge_backups_older_than(&vault, 1, 100_000, &active_ids).unwrap();
    assert_eq!(report.active_file_backup_ids_retained.len(), 2);
    assert!(
        report
            .active_file_backup_ids_retained
            .contains(&active.backup_id)
    );
    assert!(
        report
            .active_file_backup_ids_retained
            .contains(&interrupted.backup_id)
    );
    assert_eq!(
        report.active_file_copy_backup_ids_retained,
        vec![copy.backup_id.clone()]
    );
    assert_eq!(report.purged_files, vec![inactive.backup_id.clone()]);
    assert!(report.purged_file_copies.is_empty());
    verify_backup(&vault, &active.backup_id).unwrap();
    read_file_copy_backup(&vault, &copy.backup_id).unwrap();
    assert!(wcleaner_backup::verify_backup(&vault, &inactive.backup_id).is_err());

    let mut store = Store::open(&database).unwrap();
    store
        .update_operation_state(
            "op-active-retention",
            OperationState::Completed,
            &serde_json::json!({"completed_items": 2}),
            99,
        )
        .unwrap();
    drop(store);
    let readonly = ReadOnlyStore::open_existing(&database).unwrap();
    assert!(
        !active_recovery_backup_ids(&readonly)
            .unwrap()
            .contains(&active.backup_id)
    );
    assert!(
        !active_recovery_backup_ids(&readonly)
            .unwrap()
            .contains(&copy.backup_id)
    );
    assert!(
        active_recovery_backup_ids(&readonly)
            .unwrap()
            .contains(&interrupted.backup_id)
    );
    drop(readonly);

    let mut store = Store::open(&database).unwrap();
    store
        .record_operation_evidence(
            "op-interrupted-rollback-retention",
            "backup-rollback",
            &serde_json::json!({
                "format_version": 1,
                "event": "completed",
                "operation_id": "op-interrupted-rollback-retention",
                "backup_id": interrupted.backup_id,
                "backup_kind": "file",
                "detail": null,
                "created_epoch_seconds": 100
            }),
            100,
        )
        .unwrap();
    drop(store);
    let readonly = ReadOnlyStore::open_existing(&database).unwrap();
    let active_ids = active_recovery_backup_ids(&readonly).unwrap();
    assert!(!active_ids.contains(&interrupted.backup_id));
    let report = purge_backups_older_than(&vault, 1, 100_000, &active_ids).unwrap();
    assert!(report.purged_files.contains(&active.backup_id));
    assert!(report.purged_files.contains(&interrupted.backup_id));
    assert_eq!(report.purged_file_copies, vec![copy.backup_id.clone()]);
    assert!(read_file_copy_backup(&vault, &copy.backup_id).is_err());
}

#[test]
fn e2e_history_retention_keeps_unresolved_rollback_evidence_and_backups_across_reopen() {
    let temp = tempfile::tempdir().unwrap();
    let database = temp.path().join("history.db");
    let vault = temp.path().join("vault");
    let unresolved_file = temp.path().join("unresolved.txt");
    let resolved_file = temp.path().join("resolved.txt");
    let unrelated_file = temp.path().join("unrelated.txt");
    for path in [&unresolved_file, &resolved_file, &unrelated_file] {
        fs::write(path, "payload").unwrap();
    }
    let unresolved = record_file_cleanup_operation(
        &database,
        &vault,
        "op-unresolved-rollback-retention",
        std::slice::from_ref(&unresolved_file),
        10,
        true,
    )
    .remove(0);
    let resolved = record_file_cleanup_operation(
        &database,
        &vault,
        "op-resolved-rollback-retention",
        std::slice::from_ref(&resolved_file),
        10,
        true,
    )
    .remove(0);
    let unrelated = record_file_cleanup_operation(
        &database,
        &vault,
        "op-unrelated-rollback-retention",
        std::slice::from_ref(&unrelated_file),
        10,
        true,
    )
    .remove(0);
    let evidence = |operation_id: &str, backup_id: &str, event: &str, at: u64| {
        serde_json::json!({
            "format_version": 1,
            "event": event,
            "operation_id": operation_id,
            "backup_id": backup_id,
            "backup_kind": "file",
            "detail": null,
            "created_epoch_seconds": at
        })
    };
    {
        let mut store = Store::open(&database).unwrap();
        store
            .record_operation_evidence(
                "op-unresolved-rollback-retention",
                "backup-rollback",
                &evidence(
                    "op-unresolved-rollback-retention",
                    &unresolved.backup_id,
                    "started",
                    50,
                ),
                50,
            )
            .unwrap();
        store
            .record_operation_evidence(
                "op-resolved-rollback-retention",
                "backup-rollback",
                &evidence(
                    "op-resolved-rollback-retention",
                    &resolved.backup_id,
                    "started",
                    50,
                ),
                50,
            )
            .unwrap();
        store
            .record_operation_evidence(
                "op-resolved-rollback-retention",
                "backup-rollback",
                &evidence(
                    "op-resolved-rollback-retention",
                    &resolved.backup_id,
                    "completed",
                    60,
                ),
                60,
            )
            .unwrap();
        let report = store.purge_operation_history_older_than(100).unwrap();
        assert_eq!(
            report.purged_operation_ids,
            vec![
                "op-resolved-rollback-retention".to_string(),
                "op-unrelated-rollback-retention".to_string()
            ]
        );
        assert_eq!(
            report.retained_rollback_evidence_operation_ids,
            vec!["op-unresolved-rollback-retention".to_string()]
        );
    }
    // Reopen: unresolved rollback evidence and its backup remain protected.
    let readonly = ReadOnlyStore::open_existing(&database).unwrap();
    let active_ids = active_recovery_backup_ids(&readonly).unwrap();
    assert!(active_ids.contains(&unresolved.backup_id));
    assert!(!active_ids.contains(&resolved.backup_id));
    assert!(!active_ids.contains(&unrelated.backup_id));
    drop(readonly);
    let report = purge_backups_older_than(&vault, 1, 100_000, &active_ids).unwrap();
    assert_eq!(
        report.active_file_backup_ids_retained,
        vec![unresolved.backup_id.clone()]
    );
    assert!(report.purged_files.contains(&resolved.backup_id));
    assert!(report.purged_files.contains(&unrelated.backup_id));
    verify_backup(&vault, &unresolved.backup_id).unwrap();

    // A malformed rollback evidence record fails closed for both retention paths.
    let malformed_file = temp.path().join("malformed.txt");
    fs::write(&malformed_file, "payload").unwrap();
    let malformed = record_file_cleanup_operation(
        &database,
        &vault,
        "op-malformed-rollback-retention",
        std::slice::from_ref(&malformed_file),
        10,
        true,
    )
    .remove(0);
    {
        let mut store = Store::open(&database).unwrap();
        store
            .record_operation_evidence(
                "op-malformed-rollback-retention",
                "backup-rollback",
                &serde_json::json!({"event": "started"}),
                70,
            )
            .unwrap();
        let report = store.purge_operation_history_older_than(100).unwrap();
        assert!(
            report
                .retained_rollback_evidence_operation_ids
                .contains(&"op-malformed-rollback-retention".to_string())
        );
    }
    let readonly = ReadOnlyStore::open_existing(&database).unwrap();
    assert!(active_recovery_backup_ids(&readonly).is_err());
    drop(readonly);
    verify_backup(&vault, &malformed.backup_id).unwrap();
}

#[test]
fn e2e_full_registry_key_rollback_refuses_recreated_key_then_restores_when_absent() {
    use wcleaner_backup::registry::{
        RegistryBackupContext, RegistryBackupIo, RegistryKeySnapshot, RegistryValueSnapshot,
        backup_registry_key,
    };
    use wcleaner_core::RegistryView;

    let temp = tempfile::tempdir().unwrap();
    let database = temp.path().join("history.db");
    let vault = temp.path().join("vault");
    let operation_id = "op-full-registry-rollback-e2e";
    let key_path = r"HKCU\Software\WCleanerFixture\FullKey";
    let view = RegistryView::X64;
    let original_snapshot = RegistryKeySnapshot {
        key_path: key_path.into(),
        view: view.clone(),
        security_descriptor_sddl: None,
        values: vec![RegistryValueSnapshot {
            name: "Original".into(),
            data: registry_value_data("original"),
        }],
        subkeys: std::collections::BTreeMap::new(),
    };
    let mut registry = SyntheticRegistry::new("fixture-machine");
    registry.insert(original_snapshot.clone());
    let target = CleanupTarget::RegistryKey {
        path: key_path.into(),
        view: view.clone(),
    };
    let plan = OperationPlan {
        id: operation_id.into(),
        module: Module::DesktopUninstall,
        account_scope: AccountScope::CurrentUser,
        scan_intensity: Some(ScanIntensity::Safe),
        targets: vec![target.clone()],
        requested_by_sid: "fixture-user".into(),
        created_epoch_seconds: 1,
    };
    let backup_id = {
        let mut store = Store::open(&database).unwrap();
        store
            .record_operation(&plan, OperationState::Running, 2)
            .unwrap();
        let manifest = backup_registry_key(
            &registry,
            &view,
            key_path,
            RegistryBackupContext {
                vault: &vault,
                operation_id,
                now_epoch_seconds: 20,
                disk_space_probe: &AllowSpace,
            },
        )
        .unwrap();
        registry.remove_key(&view, key_path);
        store
            .record_item_checkpoint(
                operation_id,
                &target,
                OperationItemState::Completed,
                &serde_json::json!({"registry_backup_id": manifest.backup_id}),
                30,
            )
            .unwrap();
        store
            .update_operation_state(
                operation_id,
                OperationState::Completed,
                &serde_json::json!({"completed_items": 1}),
                40,
            )
            .unwrap();
        manifest.backup_id
    };

    registry.insert(RegistryKeySnapshot {
        values: vec![RegistryValueSnapshot {
            name: "Original".into(),
            data: registry_value_data("vendor reinstall"),
        }],
        ..original_snapshot.clone()
    });
    {
        let mut store = Store::open(&database).unwrap();
        let report = execute_operation_rollback(
            &mut store,
            &vault,
            operation_id,
            None,
            None,
            &mut registry,
            100,
        )
        .unwrap();
        assert!(report.restored_backup_ids.is_empty());
        assert_eq!(report.conflicted.len(), 1);
        assert_eq!(report.conflicted[0].backup_id, backup_id);
        assert!(!report.rollback_complete);
        assert_eq!(
            registry.value(&view, key_path, "Original"),
            Some(registry_value_data("vendor reinstall"))
        );
    }

    registry.remove_key(&view, key_path);
    {
        let mut store = Store::open(&database).unwrap();
        let report = execute_operation_rollback(
            &mut store,
            &vault,
            operation_id,
            None,
            None,
            &mut registry,
            200,
        )
        .unwrap();
        assert_eq!(report.restored_backup_ids.len(), 1);
        assert!(report.rollback_complete);
        assert_eq!(
            registry.snapshot_key(&view, key_path),
            Ok(original_snapshot)
        );
    }
}

#[test]
fn e2e_exact_recreated_file_is_audit_completed_without_payload_restore() {
    let temp = tempfile::tempdir().unwrap();
    let database = temp.path().join("history.db");
    let vault = temp.path().join("vault");
    let file = temp.path().join("exact.txt");
    fs::write(&file, "exact original").unwrap();
    let operation_id = "op-exact-state-rollback";
    let manifests = record_file_cleanup_operation(
        &database,
        &vault,
        operation_id,
        std::slice::from_ref(&file),
        20,
        true,
    );
    fs::write(&file, "exact original").unwrap();

    let mut store = Store::open(&database).unwrap();
    store
        .record_operation_evidence(
            operation_id,
            "backup-rollback",
            &serde_json::json!({
                "format_version": 1,
                "event": "started",
                "operation_id": operation_id,
                "backup_id": manifests[0].backup_id,
                "backup_kind": "file",
                "detail": null,
                "created_epoch_seconds": 90
            }),
            90,
        )
        .unwrap();
    drop(store);
    let mut store = Store::open(&database).unwrap();
    let report = execute_operation_rollback(
        &mut store,
        &vault,
        operation_id,
        None,
        None,
        &mut UnusedRegistry,
        100,
    )
    .unwrap();
    assert!(report.restored_backup_ids.is_empty());
    assert_eq!(
        report.already_restored_backup_ids,
        vec![manifests[0].backup_id.clone()]
    );
    assert!(report.rollback_complete);
    let journal = store.operation_journal_entries(operation_id).unwrap();
    assert!(journal.iter().any(|entry| {
        entry.transition == "evidence:backup-rollback"
            && entry.payload_json.contains("no payload rewrite was needed")
    }));
}

/// Leftover keys are backed up after their subkeys were removed. The subkey may
/// be restored on its own before the key above it.
#[test]
fn e2e_leftover_key_comes_back_around_a_subkey_that_was_restored_first() {
    use wcleaner_backup::registry::{
        RegistryBackupContext, RegistryKeySnapshot, RegistryValueSnapshot, backup_registry_key,
    };
    use wcleaner_core::RegistryView;

    let temp = tempfile::tempdir().unwrap();
    let vault = temp.path().join("vault");
    let operation_id = "op-leftover-key";
    let key_path = r"HKCU\Software\WCleanerFixture\App";
    let view = RegistryView::X64;
    let key = |path: String, value: Option<&str>| RegistryKeySnapshot {
        key_path: path,
        view: RegistryView::X64,
        security_descriptor_sddl: None,
        values: value
            .map(|value| RegistryValueSnapshot {
                name: "Setting".into(),
                data: registry_value_data(value),
            })
            .into_iter()
            .collect(),
        subkeys: std::collections::BTreeMap::new(),
    };
    let mut registry = SyntheticRegistry::new("fixture-machine");
    registry.insert(key(key_path.into(), Some("app")));
    let mut store = Store::open(temp.path().join("history.db")).unwrap();
    let plan = OperationPlan {
        id: operation_id.into(),
        module: Module::DesktopUninstall,
        account_scope: AccountScope::CurrentUser,
        scan_intensity: Some(ScanIntensity::Safe),
        targets: vec![CleanupTarget::RegistryKey {
            path: key_path.into(),
            view: view.clone(),
        }],
        requested_by_sid: "fixture-user".into(),
        created_epoch_seconds: 1,
    };
    store
        .record_operation(&plan, OperationState::Completed, 2)
        .unwrap();
    backup_registry_key(
        &registry,
        &view,
        key_path,
        RegistryBackupContext {
            vault: &vault,
            operation_id,
            now_epoch_seconds: 20,
            disk_space_probe: &AllowSpace,
        },
    )
    .unwrap();

    let mut current = key(key_path.into(), None);
    let window = key(format!(r"{key_path}\Window"), Some("dark"));
    current.subkeys.insert("Window".into(), window.clone());
    registry.insert(current);
    let report = execute_operation_rollback(
        &mut store,
        &vault,
        operation_id,
        None,
        None,
        &mut registry,
        100,
    )
    .unwrap();
    assert_eq!(report.restored_backup_ids.len(), 1);
    assert!(report.conflicted.is_empty());
    let restored = &registry.keys[&SyntheticRegistry::key_id(&view, key_path)];
    assert_eq!(restored.values, key(String::new(), Some("app")).values);
    assert_eq!(restored.subkeys["Window"], window);
}
