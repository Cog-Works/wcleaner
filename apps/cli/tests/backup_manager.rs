#![cfg(windows)]

use std::path::{Path, PathBuf};
use std::process::{Command, Output};

use wcleaner_backup::{BackupManifest, DiskSpaceProbe, quarantine_path};
use wcleaner_core::{AccountScope, CleanupTarget, Module, OperationPlan, ScanIntensity};
use wcleaner_storage::{OperationItemState, OperationState, Store};

struct AllowSpace;

impl DiskSpaceProbe for AllowSpace {
    fn ensure_free_space(&self, _vault: &Path, _required_bytes: u64) -> Result<(), String> {
        Ok(())
    }
}

fn cli_output(args: &[String]) -> Output {
    Command::new(env!("CARGO_BIN_EXE_wcleaner-cli"))
        .args(args)
        .output()
        .unwrap()
}

fn cli_json(args: &[String]) -> serde_json::Value {
    let output = cli_output(args);
    assert!(
        output.status.success(),
        "CLI failed: status={:?}\nstdout={}\nstderr={}",
        output.status,
        String::from_utf8_lossy(&output.stdout),
        String::from_utf8_lossy(&output.stderr)
    );
    serde_json::from_slice(&output.stdout).unwrap_or_else(|error| {
        panic!(
            "CLI stdout was not JSON: {error}; stdout={}",
            String::from_utf8_lossy(&output.stdout)
        )
    })
}

fn cli_error(args: &[String]) -> (i32, serde_json::Value) {
    let output = cli_output(args);
    assert!(
        !output.status.success(),
        "CLI unexpectedly succeeded: stdout={}",
        String::from_utf8_lossy(&output.stdout)
    );
    (
        output.status.code().unwrap_or(-1),
        serde_json::from_slice(&output.stderr).unwrap_or_else(|error| {
            panic!(
                "CLI stderr was not JSON: {error}; stderr={}",
                String::from_utf8_lossy(&output.stderr)
            )
        }),
    )
}

fn cleanup_target(path: &Path) -> CleanupTarget {
    if path.is_dir() {
        CleanupTarget::Directory {
            path: path.display().to_string(),
        }
    } else {
        CleanupTarget::File {
            path: path.display().to_string(),
        }
    }
}

fn install_target() -> CleanupTarget {
    CleanupTarget::InstallEntry {
        stable_id: "cli-backup-manager-fixture".into(),
        expected_identity_sha256: "fixture-identity".into(),
        approved_unsigned_sha256: None,
    }
}

fn record_file_operation(
    database: &Path,
    vault: &Path,
    operation_id: &str,
    files: &[PathBuf],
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
            OperationItemState::Completed,
            &serde_json::json!({"vendor_uninstall":"completed","recoverable":false}),
            3,
        )
        .unwrap();
    let mut manifests = Vec::new();
    for (index, (target, path)) in targets[1..].iter().zip(files).enumerate() {
        let manifest = quarantine_path(
            path,
            vault,
            operation_id,
            target,
            10 + index as u64,
            &AllowSpace,
        )
        .unwrap();
        store
            .record_item_checkpoint(
                operation_id,
                target,
                OperationItemState::Completed,
                &serde_json::to_value(&manifest).unwrap(),
                20 + index as u64,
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
                40,
            )
            .unwrap();
    }
    manifests
}

fn backup_args(database: &Path, vault: &Path, operation_id: &str, verb: &str) -> Vec<String> {
    vec![
        "backup".into(),
        verb.into(),
        "--database".into(),
        database.display().to_string(),
        "--vault".into(),
        vault.display().to_string(),
        "--operation-id".into(),
        operation_id.into(),
    ]
}

fn string_list(value: &serde_json::Value, key: &str) -> Vec<String> {
    value[key]
        .as_array()
        .unwrap_or_else(|| panic!("missing array {key}: {value}"))
        .iter()
        .filter_map(|item| item.as_str().map(str::to_string))
        .collect()
}

#[test]
fn cli_rollback_restores_subset_then_remainder_in_new_processes_and_reports_conflicts() {
    let temp = tempfile::tempdir().unwrap();
    let database = temp.path().join("history.db");
    let vault = temp.path().join("vault");
    let first = temp.path().join("first.txt");
    let second = temp.path().join("second.txt");
    std::fs::write(&first, "first original").unwrap();
    std::fs::write(&second, "second original").unwrap();
    let operation_id = "op-cli-backup-manager";
    let manifests = record_file_operation(
        &database,
        &vault,
        operation_id,
        &[first.clone(), second.clone()],
        true,
    );
    let first_id = manifests[0].backup_id.clone();
    let second_id = manifests[1].backup_id.clone();
    assert!(!first.exists());
    assert!(!second.exists());

    let plan = cli_json(&backup_args(
        &database,
        &vault,
        operation_id,
        "rollback-plan",
    ));
    assert_eq!(plan["read_only"].as_bool(), Some(true));
    assert_eq!(string_list(&plan, "pending_backup_ids").len(), 2);
    assert_eq!(plan["vendor_changes"].as_array().unwrap().len(), 1);
    assert_eq!(plan["vendor_changes_reversible"].as_bool(), Some(false));
    assert!(
        plan["vendor_reinstall_limit"]
            .as_str()
            .unwrap()
            .contains("does not reinstall")
    );

    let unconfirmed = backup_args(&database, &vault, operation_id, "rollback");
    let (code, error) = cli_error(&unconfirmed);
    assert_eq!(code, 3, "{error}");
    assert_eq!(error["error"]["class"].as_str(), Some("approval_required"));
    assert!(!first.exists());

    let mut unknown = backup_args(&database, &vault, operation_id, "rollback");
    unknown.extend([
        "--backup-id".into(),
        "not-a-real-backup".into(),
        "--confirm".into(),
    ]);
    let (code, error) = cli_error(&unknown);
    assert_eq!(code, 4, "{error}");
    assert!(!first.exists());

    let mut restore_first = backup_args(&database, &vault, operation_id, "rollback");
    restore_first.extend([
        "--item-key".into(),
        manifests[0].item_key.clone(),
        "--confirm".into(),
    ]);
    let report = cli_json(&restore_first);
    assert_eq!(
        string_list(&report, "restored_backup_ids"),
        vec![first_id.clone()]
    );
    assert_eq!(std::fs::read_to_string(&first).unwrap(), "first original");
    assert!(!second.exists());

    std::fs::write(&second, "vendor reinstall replacement").unwrap();
    let restarted_plan = cli_json(&backup_args(
        &database,
        &vault,
        operation_id,
        "rollback-plan",
    ));
    assert_eq!(
        string_list(&restarted_plan, "conflicted_backup_ids"),
        vec![second_id.clone()]
    );
    assert_eq!(
        string_list(&restarted_plan, "selected_backup_ids"),
        vec![second_id.clone()]
    );

    let mut restore_remainder = backup_args(&database, &vault, operation_id, "rollback");
    restore_remainder.push("--confirm".into());
    let report = cli_json(&restore_remainder);
    assert!(string_list(&report, "restored_backup_ids").is_empty());
    assert_eq!(report["conflicted"].as_array().unwrap().len(), 1);
    assert_eq!(report["rollback_complete"].as_bool(), Some(false));
    assert_eq!(
        std::fs::read_to_string(&second).unwrap(),
        "vendor reinstall replacement"
    );

    std::fs::remove_file(&second).unwrap();
    let report = cli_json(&restore_remainder);
    assert_eq!(
        string_list(&report, "restored_backup_ids"),
        vec![second_id.clone()]
    );
    assert_eq!(report["rollback_complete"].as_bool(), Some(true));
    assert_eq!(std::fs::read_to_string(&second).unwrap(), "second original");

    let details = vec![
        "backup".into(),
        "operation-details".into(),
        "--database".into(),
        database.display().to_string(),
        "--vault".into(),
        vault.display().to_string(),
        "--operation-id".into(),
        operation_id.into(),
    ];
    let details_json = cli_json(&details);
    assert_eq!(
        details_json["vendor_changes_reversible"].as_bool(),
        Some(false)
    );
    assert_eq!(
        details_json["rollback"]["already_restored_backup_ids"]
            .as_array()
            .unwrap()
            .len(),
        2
    );
    assert_eq!(
        details_json["rollback"]["vendor_changes"]
            .as_array()
            .unwrap()
            .len(),
        1
    );

    let storage = cli_json(&[
        "backup".into(),
        "storage-info".into(),
        "--vault".into(),
        vault.display().to_string(),
    ]);
    assert_eq!(storage["vault_source"].as_str(), Some("cli_argument"));
    assert_eq!(
        storage["storage_settings"]["active_recovery_sets_survive_expiry"].as_bool(),
        Some(true)
    );
    assert_eq!(
        storage["storage_settings"]["automatic_retention_enabled"].as_bool(),
        Some(false)
    );
}

#[test]
fn cli_age_purge_retains_backups_for_unfinished_recovery() {
    let temp = tempfile::tempdir().unwrap();
    let database = temp.path().join("history.db");
    let vault = temp.path().join("vault");
    let active_file = temp.path().join("active.txt");
    std::fs::write(&active_file, "active payload").unwrap();
    let operation_id = "op-cli-active-retention";
    let manifests = record_file_operation(
        &database,
        &vault,
        operation_id,
        std::slice::from_ref(&active_file),
        false,
    );
    let active_id = manifests[0].backup_id.clone();

    let purge = cli_json(&[
        "backup".into(),
        "purge-older-than".into(),
        "--vault".into(),
        vault.display().to_string(),
        "--database".into(),
        database.display().to_string(),
        "--days".into(),
        "1".into(),
        "--confirm".into(),
    ]);
    assert_eq!(
        string_list(&purge, "active_file_backup_ids_retained"),
        vec![active_id.clone()]
    );
    assert!(string_list(&purge, "purged_files").is_empty());
    assert!(vault.join("backups").join(&active_id).exists());
}
