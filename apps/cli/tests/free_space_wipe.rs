#![cfg(windows)]

use std::path::Path;
use std::process::{Command, Output};

fn cli_output(args: &[String]) -> Output {
    Command::new(env!("CARGO_BIN_EXE_wcleaner-cli"))
        .args(args)
        .output()
        .unwrap()
}

fn cli_error(args: &[String]) -> (i32, serde_json::Value, String) {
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
        String::from_utf8_lossy(&output.stdout).into_owned(),
    )
}

fn free_space_args(drive: &str, database: &Path) -> Vec<String> {
    vec![
        "wipe".into(),
        "free-space".into(),
        "--drive".into(),
        drive.into(),
        "--database".into(),
        database.display().to_string(),
    ]
}

fn system_drive() -> String {
    std::env::var("SystemDrive").unwrap_or_else(|_| "C:".into())
}

fn unavailable_drive_letter() -> char {
    for letter in ('A'..='Z').rev() {
        let drive = format!("{letter}:");
        let root = format!("{letter}:\\");
        if !Path::new(&root).exists() && wcleaner_windows::volume_space_info(&drive).is_err() {
            return letter;
        }
    }
    panic!("free-space tests require at least one unmapped drive letter")
}

struct SubstDrive {
    drive: String,
}

impl SubstDrive {
    fn mount(target: &Path) -> Option<Self> {
        for letter in ('A'..='Z').rev() {
            let drive = format!("{letter}:");
            let root = format!("{letter}:\\");
            if Path::new(&root).exists() || wcleaner_windows::volume_space_info(&drive).is_ok() {
                continue;
            }
            let status = Command::new("subst")
                .arg(&drive)
                .arg(target)
                .status()
                .ok()?;
            if status.success() {
                return Some(Self { drive });
            }
        }
        None
    }
}

impl Drop for SubstDrive {
    fn drop(&mut self) {
        let _ = Command::new("subst").arg(&self.drive).arg("/D").status();
    }
}

#[test]
fn scan_only_reviews_volume_without_history_or_mutation() {
    let temp = tempfile::tempdir().unwrap();
    let database = temp.path().join("history.db");
    let mut args = free_space_args(&system_drive(), &database);
    args.extend([
        "--scan-only".into(),
        "--passes".into(),
        "2".into(),
        "--max-fill-mb".into(),
        "5".into(),
        "--min-free-mb".into(),
        "1".into(),
    ]);

    let output = cli_output(&args);

    assert!(
        output.status.success(),
        "scan-only failed: status={:?}\nstdout={}\nstderr={}",
        output.status,
        String::from_utf8_lossy(&output.stdout),
        String::from_utf8_lossy(&output.stderr)
    );
    let json: serde_json::Value = serde_json::from_slice(&output.stdout).unwrap();
    assert_eq!(json["scan_only"].as_bool(), Some(true));
    assert_eq!(json["mutation_enabled"].as_bool(), Some(false));
    assert_eq!(json["journal_operation_created"].as_bool(), Some(false));
    assert_eq!(json["account_scope"].as_str(), Some("machine"));
    assert_eq!(json["physical_erasure_guaranteed"].as_bool(), Some(false));
    assert_eq!(json["review"]["passes"].as_u64(), Some(2));
    assert_eq!(
        json["review"]["max_fill_bytes"].as_u64(),
        Some(5 * 1024 * 1024)
    );
    assert!(json["device"]["drive_type"].as_str().is_some());
    assert!(
        json["honest_limitations"]
            .as_array()
            .unwrap()
            .iter()
            .any(|limitation| limitation.as_str().unwrap().contains("SSD")),
        "{json}"
    );
    assert!(
        !database.exists(),
        "read-only free-space review created a history database"
    );
}

#[test]
fn scan_only_reports_low_space_blocker_without_history_or_mutation() {
    let temp = tempfile::tempdir().unwrap();
    let database = temp.path().join("history.db");
    let mut args = free_space_args(&system_drive(), &database);
    args.extend([
        "--scan-only".into(),
        "--min-free-mb".into(),
        (u64::MAX / 2).to_string(),
    ]);

    let output = cli_output(&args);

    assert!(
        output.status.success(),
        "scan-only low-space review failed: status={:?}\nstdout={}\nstderr={}",
        output.status,
        String::from_utf8_lossy(&output.stdout),
        String::from_utf8_lossy(&output.stderr)
    );
    let json: serde_json::Value = serde_json::from_slice(&output.stdout).unwrap();
    assert_eq!(json["scan_only"].as_bool(), Some(true));
    assert_eq!(json["mutation_enabled"].as_bool(), Some(false));
    assert_eq!(json["eligible"].as_bool(), Some(false));
    assert!(
        json["blocking_reasons"]
            .as_array()
            .unwrap()
            .iter()
            .any(|reason| reason.as_str().unwrap().contains("insufficient free space")),
        "{json}"
    );
    assert!(!database.exists());
}

#[test]
fn scan_only_and_irreversible_confirmation_are_rejected_together() {
    let temp = tempfile::tempdir().unwrap();
    let database = temp.path().join("history.db");
    let mut args = free_space_args(&system_drive(), &database);
    args.push("--scan-only".into());
    args.push("--confirm-irreversible".into());

    let (code, error, stdout) = cli_error(&args);

    assert_eq!(code, 4, "{error}");
    assert_eq!(error["error"]["class"].as_str(), Some("target_invalid"));
    assert!(
        error["error"]["message"]
            .as_str()
            .unwrap()
            .contains("--scan-only"),
        "{error}"
    );
    assert!(stdout.is_empty(), "unexpected stdout: {stdout}");
    assert!(!database.exists());
}

#[test]
fn scan_only_and_progress_are_rejected_together() {
    let temp = tempfile::tempdir().unwrap();
    let database = temp.path().join("history.db");
    let mut args = free_space_args(&system_drive(), &database);
    args.push("--scan-only".into());
    args.push("--progress".into());

    let (code, error, stdout) = cli_error(&args);

    assert_eq!(code, 4, "{error}");
    assert_eq!(error["error"]["class"].as_str(), Some("target_invalid"));
    assert!(
        error["error"]["message"]
            .as_str()
            .unwrap()
            .contains("--progress"),
        "{error}"
    );
    assert!(stdout.is_empty(), "unexpected stdout: {stdout}");
    assert!(!database.exists());
}

#[test]
fn missing_irreversible_confirmation_is_approval_error_before_drive_probe() {
    let temp = tempfile::tempdir().unwrap();
    let database = temp.path().join("history.db");
    let unavailable = format!("{}:", unavailable_drive_letter());
    let args = free_space_args(&unavailable, &database);

    let (code, error, stdout) = cli_error(&args);

    assert_eq!(code, 3, "{error}");
    assert_eq!(error["error"]["class"].as_str(), Some("approval_required"));
    assert!(
        error["error"]["message"]
            .as_str()
            .unwrap()
            .contains("--confirm-irreversible"),
        "{error}"
    );
    assert!(stdout.is_empty(), "unexpected stdout: {stdout}");
    assert!(!database.exists());
}

#[test]
fn unavailable_drive_is_rejected_before_worker_launch_or_history() {
    let temp = tempfile::tempdir().unwrap();
    let database = temp.path().join("history.db");
    let unavailable = format!("{}:", unavailable_drive_letter());
    let mut args = free_space_args(&unavailable, &database);
    args.push("--confirm-irreversible".into());
    args.push("--min-free-mb".into());
    args.push("1".into());

    let (code, error, stdout) = cli_error(&args);

    assert_eq!(code, 4, "{error}");
    assert_eq!(error["error"]["class"].as_str(), Some("target_invalid"));
    assert!(
        error["error"]["message"]
            .as_str()
            .unwrap()
            .contains("drive rejected"),
        "{error}"
    );
    assert!(stdout.is_empty(), "unexpected stdout: {stdout}");
    assert!(!database.exists());
}

#[test]
fn zero_free_margin_is_rejected_before_mutation() {
    let temp = tempfile::tempdir().unwrap();
    let database = temp.path().join("history.db");
    let mut args = free_space_args(&system_drive(), &database);
    args.push("--confirm-irreversible".into());
    args.push("--min-free-mb".into());
    args.push("0".into());

    let (code, error, _stdout) = cli_error(&args);

    assert_eq!(code, 4, "{error}");
    assert_eq!(error["error"]["class"].as_str(), Some("target_invalid"));
    assert!(
        error["error"]["message"]
            .as_str()
            .unwrap()
            .contains("margin must be positive"),
        "{error}"
    );
    assert!(!database.exists());
}

#[test]
fn impossible_free_margin_is_blocked_before_worker_launch_or_mutation() {
    let temp = tempfile::tempdir().unwrap();
    let database = temp.path().join("history.db");
    let mut args = free_space_args(&system_drive(), &database);
    args.push("--confirm-irreversible".into());
    args.push("--min-free-mb".into());
    args.push((u64::MAX / 2).to_string());

    let (code, error, _stdout) = cli_error(&args);

    assert_eq!(code, 5, "{error}");
    assert_eq!(error["error"]["class"].as_str(), Some("blocked_by_state"));
    assert!(
        error["error"]["message"]
            .as_str()
            .unwrap()
            .contains("insufficient free space"),
        "{error}"
    );
    assert!(!database.exists());
}

#[test]
fn substituted_drive_alias_is_rejected_during_scan_only_review() {
    let temp = tempfile::tempdir().unwrap();
    let database = temp.path().join("history.db");
    let backing = temp.path().join("backing-directory");
    std::fs::create_dir(&backing).unwrap();
    let Some(subst) = SubstDrive::mount(&backing) else {
        eprintln!("subst is unavailable in this test environment");
        return;
    };
    let mut args = free_space_args(&subst.drive, &database);
    args.push("--scan-only".into());
    args.push("--min-free-mb".into());
    args.push("1".into());

    let (code, error, _stdout) = cli_error(&args);

    assert_eq!(code, 4, "{error}");
    assert_eq!(error["error"]["class"].as_str(), Some("target_invalid"));
    assert!(
        error["error"]["message"]
            .as_str()
            .unwrap()
            .contains("redirected or substituted"),
        "{error}"
    );
    assert!(!database.exists());
    assert!(
        !backing.join("WCleanerWipeTemp").exists(),
        "scan-only review created a wipe workspace"
    );
}
