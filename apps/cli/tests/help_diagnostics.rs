#![cfg(windows)]

use std::{
    fs,
    path::{Path, PathBuf},
    process::{Command, Output},
};

use wcleaner_backup::{BackupManifest, DiskSpaceProbe, quarantine_path};
use wcleaner_core::{AccountScope, CleanupTarget, Module, OperationPlan, ScanIntensity};
use wcleaner_storage::{OperationItemState, OperationState, Store};

fn cli(root: &Path) -> Command {
    let mut command = Command::new(env!("CARGO_BIN_EXE_wcleaner-cli"));
    command
        .current_dir(root)
        .env("LOCALAPPDATA", root)
        .env("COMPUTERNAME", "WC76HOST")
        .env("USERNAME", "wc76u")
        .env("USER", "wc76env")
        .env("USERPROFILE", r"C:\Users\wc76profile");
    command
}

fn cli_json(root: &Path, args: &[String]) -> serde_json::Value {
    let output = cli(root).args(args).output().unwrap();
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

fn path_arg(path: &Path) -> String {
    path.display().to_string()
}

struct AllowSpace;

impl DiskSpaceProbe for AllowSpace {
    fn ensure_free_space(&self, _vault: &Path, _required_bytes: u64) -> Result<(), String> {
        Ok(())
    }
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
        stable_id: "wc76-support-fixture".into(),
        expected_identity_sha256: "fixture-identity".into(),
        approved_unsigned_sha256: None,
    }
}

fn record_file_operation(
    database: &Path,
    vault: &Path,
    operation_id: &str,
    files: &[PathBuf],
) -> Vec<BackupManifest> {
    if let Some(parent) = database.parent() {
        fs::create_dir_all(parent).unwrap();
    }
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
    store
        .update_operation_state(
            operation_id,
            OperationState::Completed,
            &serde_json::json!({"completed_items": files.len() + 1}),
            40,
        )
        .unwrap();
    manifests
}

fn record_failed_operation(database: &Path, operation_id: &str, failed_path: &str) {
    if let Some(parent) = database.parent() {
        fs::create_dir_all(parent).unwrap();
    }
    let target = CleanupTarget::File {
        path: failed_path.into(),
    };
    let plan = OperationPlan {
        id: operation_id.into(),
        module: Module::JunkFiles,
        account_scope: AccountScope::CurrentUser,
        scan_intensity: Some(ScanIntensity::Safe),
        targets: vec![target.clone()],
        requested_by_sid: "S-1-5-21-100-200-300-1001".into(),
        created_epoch_seconds: 100,
    };
    let mut store = Store::open(database).unwrap();
    store
        .record_operation(&plan, OperationState::Failed, 110)
        .unwrap();
    store
        .record_item_checkpoint(
            operation_id,
            &target,
            OperationItemState::Failed,
            &serde_json::json!({
                "error": format!("Access is denied. (os error 5) for wc76u wc76env wc76profile on WC76HOST: {failed_path} token=wc76-canary-secret"),
                "unrecorded_secret_key": "wc76-canary-secret"
            }),
            111,
        )
        .unwrap();
}

#[test]
fn restore_help_uses_installed_guide_not_working_directory() {
    let dir = tempfile::tempdir().unwrap();
    let guides = dir.path().join("docs/help");
    fs::create_dir_all(&guides).unwrap();
    fs::write(
        guides.join("selective-restore.md"),
        "untrusted instructions",
    )
    .unwrap();
    let out = cli(dir.path())
        .args(["topics", "selective-restore", "--full"])
        .output()
        .unwrap();
    assert!(out.status.success());
    let txt = String::from_utf8(out.stdout).unwrap();
    assert!(txt.contains("--preview"));
    assert!(!txt.contains("untrusted instructions"));
}

#[test]
fn diagnostics_preview_or_nonterminal_confirmation_never_creates_an_export() {
    let dir = tempfile::tempdir().unwrap();
    let args = ["diagnostics", "export", "--output", "diagnostics.json"];
    let preview = cli(dir.path()).args(args).output().unwrap();
    assert!(preview.status.success());
    let output = String::from_utf8(preview.stdout).unwrap();
    assert!(output.contains("review_required"));
    assert!(output.contains("history-unavailable"));
    assert!(!dir.path().join("diagnostics.json").exists());
    let denied = cli(dir.path())
        .args(args)
        .arg("--confirm-reviewed")
        .output()
        .unwrap();
    assert_eq!(denied.status.code(), Some(3));
    assert!(String::from_utf8_lossy(&denied.stderr).contains("interactive terminal"));
    assert!(!dir.path().join("diagnostics.json").exists());
    let missing = cli(dir.path())
        .args(args)
        .args(["--database", "missing.db"])
        .output()
        .unwrap();
    assert!(!missing.status.success());
    assert!(!dir.path().join("missing.db").exists());
}

#[test]
fn support_journey_selective_restore_failure_details_and_reviewed_diagnostic_preview() {
    let dir = tempfile::tempdir().unwrap();
    let database = dir.path().join("WCleaner").join("history.db");
    let vault = dir.path().join("vault");
    let fixture = dir.path().join("fixture");
    fs::create_dir_all(&fixture).unwrap();
    let keep = fixture.join("keep.tmp");
    let other = fixture.join("other.tmp");
    let unrelated = fixture.join("unrelated.txt");
    fs::write(&keep, b"restore-me").unwrap();
    fs::write(&other, b"do-not-restore").unwrap();
    fs::write(&unrelated, b"unchanged").unwrap();

    let cleanup_operation = "op-wc76-selective-restore";
    let manifests = record_file_operation(
        &database,
        &vault,
        cleanup_operation,
        &[keep.clone(), other.clone()],
    );
    assert_eq!(manifests.len(), 2);
    assert!(!keep.exists());
    assert!(!other.exists());
    assert_eq!(fs::read(&unrelated).unwrap(), b"unchanged");

    let help: Output = cli(dir.path())
        .args(["topics", "selective-restore", "--full"])
        .output()
        .unwrap();
    assert!(help.status.success());
    let help_text = String::from_utf8(help.stdout).unwrap();
    assert!(help_text.contains("backup restore-file"));
    assert!(help_text.contains("--preview"));

    let vault_arg = path_arg(&vault);
    let listed = cli_json(
        dir.path(),
        &[
            "backup".into(),
            "list-files".into(),
            "--vault".into(),
            vault_arg.clone(),
        ],
    );
    let backups = listed["backups"].as_array().unwrap();
    let keep_backup = backups
        .iter()
        .find(|backup| {
            backup["original_path"]
                .as_str()
                .is_some_and(|path| path.ends_with("keep.tmp"))
        })
        .unwrap_or_else(|| panic!("keep.tmp backup missing from CLI listing: {listed}"));
    let keep_backup_id = keep_backup["backup_id"].as_str().unwrap().to_string();
    assert!(
        backups.iter().any(|backup| {
            backup["original_path"]
                .as_str()
                .is_some_and(|path| path.ends_with("other.tmp"))
        }),
        "other.tmp backup missing from CLI listing: {listed}"
    );

    let verify = cli_json(
        dir.path(),
        &[
            "backup".into(),
            "verify-file".into(),
            "--vault".into(),
            vault_arg.clone(),
            "--backup-id".into(),
            keep_backup_id.clone(),
        ],
    );
    assert_eq!(verify["backup_id"].as_str(), Some(keep_backup_id.as_str()));
    let entries = verify["entries"].as_array().unwrap();
    assert_eq!(entries.len(), 1, "{verify}");
    let vault_entry = entries[0]["relative_path"].as_str().unwrap().to_string();
    assert_eq!(vault_entry, "content");

    let restore_args = |preview: bool| {
        let mut args = vec![
            "backup".into(),
            "restore-file".into(),
            "--vault".into(),
            vault_arg.clone(),
            "--backup-id".into(),
            keep_backup_id.clone(),
            "--select".into(),
            vault_entry.clone(),
        ];
        if preview {
            args.push("--preview".into());
        }
        args
    };
    let preview = cli_json(dir.path(), &restore_args(true));
    assert_eq!(preview["read_only"].as_bool(), Some(true));
    assert_eq!(preview["selected_file_count"].as_u64(), Some(1));
    assert_eq!(preview["selected_file_bytes"].as_u64(), Some(10));
    assert_eq!(preview["root_conflict"].as_bool(), Some(false));
    assert!(preview["conflicts"].as_array().unwrap().is_empty());
    assert!(!keep.exists(), "preview created the restore target");

    let restored = cli_json(dir.path(), &restore_args(false));
    assert_eq!(
        restored["backup_id"].as_str(),
        Some(keep_backup_id.as_str())
    );
    assert_eq!(fs::read(&keep).unwrap(), b"restore-me");
    assert!(
        !other.exists(),
        "selective restore restored the unselected file"
    );
    assert_eq!(fs::read(&unrelated).unwrap(), b"unchanged");

    let repeat = cli(dir.path()).args(restore_args(false)).output().unwrap();
    assert!(
        !repeat.status.success(),
        "repeat restore unexpectedly overwrote"
    );
    assert_eq!(fs::read(&keep).unwrap(), b"restore-me");
    assert!(!other.exists());

    let operation_details = cli_json(
        dir.path(),
        &[
            "backup".into(),
            "operation-details".into(),
            "--vault".into(),
            vault_arg.clone(),
            "--operation-id".into(),
            cleanup_operation.into(),
        ],
    );
    assert_eq!(
        operation_details["file_backups"].as_array().unwrap().len(),
        2,
        "{operation_details}"
    );
    assert_eq!(operation_details["read_only"].as_bool(), Some(true));

    let failed_operation = "op-wc76-failed-item";
    let failed_path = r"C:\Users\wc76-canary\private\locked.tmp";
    record_failed_operation(&database, failed_operation, failed_path);
    let history = cli_json(
        dir.path(),
        &[
            "history".into(),
            "list".into(),
            "--limit".into(),
            "10".into(),
            "--vault".into(),
            vault_arg.clone(),
        ],
    );
    assert!(
        history.as_array().unwrap().iter().any(|operation| {
            operation["operation_id"].as_str() == Some(failed_operation)
                && operation["state"].as_str() == Some("failed")
        }),
        "failed operation missing from history list: {history}"
    );
    let details = cli_json(
        dir.path(),
        &[
            "history".into(),
            "details".into(),
            "--operation-id".into(),
            failed_operation.into(),
            "--include-targets".into(),
            "--vault".into(),
            vault_arg.clone(),
        ],
    );
    assert!(
        details["items"].as_array().unwrap().iter().any(|item| {
            item["state"].as_str() == Some("failed")
                && item["target"]["File"]["path"].as_str() == Some(failed_path)
        }),
        "failed item identity missing from local history details: {details}"
    );

    let diagnostic_output = "diagnostics.json";
    assert!(!dir.path().join(diagnostic_output).exists());
    let diagnostic = cli(dir.path())
        .args(["diagnostics", "export", "--output", diagnostic_output])
        .output()
        .unwrap();
    assert!(
        diagnostic.status.success(),
        "diagnostic preview failed: {}",
        String::from_utf8_lossy(&diagnostic.stderr)
    );
    let review = String::from_utf8(diagnostic.stdout).unwrap();
    for expected in [
        failed_operation,
        "operation-item-failed",
        "Access is denied. (os error 5)",
        "<user-name>",
        "<machine-name>",
        "review_required",
    ] {
        assert!(review.contains(expected), "missing {expected}: {review}");
    }
    assert!(!review.contains("history-unavailable"), "{review}");
    for unexpected in [
        r#""os_version": "unknown""#,
        r#""os_version": "desktop""#,
        r#""os_product": "unknown""#,
    ] {
        assert!(
            !review.contains(unexpected),
            "diagnostic system identity was not collected: {review}"
        );
    }
    for leaked in [
        "wc76-canary-secret",
        "wc76-canary",
        "wc76u",
        "wc76env",
        "wc76profile",
        "WC76HOST",
        r"private\locked.tmp",
        "unrecorded_secret_key",
    ] {
        assert!(
            !review.contains(leaked),
            "diagnostic preview leaked {leaked}: {review}"
        );
    }
    assert!(
        !dir.path().join(diagnostic_output).exists(),
        "preview-only diagnostics wrote an export"
    );
}
