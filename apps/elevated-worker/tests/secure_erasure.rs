#![cfg(windows)]

use std::io::Write;
use std::path::{Path, PathBuf};
use std::process::{Command, Stdio};
use wcleaner_core::{
    AccountScope, Approval, CleanupTarget, Module, OperationPlan, PrivilegedOperation,
    PrivilegedRequest, ScanIntensity,
};

fn secure_erasure_request(
    operation_id: &str,
    path: &Path,
    expected_fingerprint: &str,
) -> PrivilegedRequest {
    let path_string = path.display().to_string();
    let plan = OperationPlan {
        id: operation_id.into(),
        module: Module::PermanentErasure,
        account_scope: AccountScope::Machine,
        scan_intensity: Some(ScanIntensity::Safe),
        targets: vec![CleanupTarget::SecureErasure {
            path: path_string.clone(),
            passes: 1,
            allow_user_data: false,
            expected_fingerprint: expected_fingerprint.into(),
        }],
        requested_by_sid: "S-1-5-secure-erasure-fixture-user".into(),
        created_epoch_seconds: 10,
    };
    PrivilegedRequest {
        approval: Approval {
            operation_id: plan.id.clone(),
            plan_fingerprint: plan.fingerprint(),
            account_scope: plan.account_scope.clone(),
            granted_by_sid: plan.requested_by_sid.clone(),
            expires_epoch_seconds: 100,
        },
        operation: PrivilegedOperation::SecurelyDeletePath {
            operation_id: plan.id.clone(),
            path: path_string,
            passes: 1,
            allow_user_data: false,
            expected_fingerprint: expected_fingerprint.into(),
        },
        executing_user_sid: plan.requested_by_sid.clone(),
        now_epoch_seconds: 20,
        plan,
    }
}

fn worker_output(request: &PrivilegedRequest, vault: &Path) -> String {
    let input = serde_json::to_string(request).unwrap() + "\n";
    let mut child = Command::new(env!("CARGO_BIN_EXE_wcleaner-elevated-worker"))
        .env("WCLEANER_BACKUP_VAULT", vault)
        .stdin(Stdio::piped())
        .stdout(Stdio::piped())
        .stderr(Stdio::piped())
        .spawn()
        .unwrap();
    child
        .stdin
        .as_mut()
        .unwrap()
        .write_all(input.as_bytes())
        .unwrap();
    let output = child.wait_with_output().unwrap();
    let stdout = String::from_utf8(output.stdout).unwrap();
    assert!(
        output.status.success(),
        "worker process failed: status={:?}\nstdout={stdout}\nstderr={}",
        output.status,
        String::from_utf8_lossy(&output.stderr)
    );
    stdout
}

fn unavailable_drive_letter() -> char {
    for letter in ('A'..='Z').rev() {
        let drive = format!("{letter}:");
        let root = format!("{letter}:\\");
        if !Path::new(&root).exists() && wcleaner_windows::volume_space_info(&drive).is_err() {
            return letter;
        }
    }
    panic!("secure-erasure device test requires at least one unmapped drive letter")
}

fn volume_root(path: &Path) -> PathBuf {
    path.ancestors()
        .last()
        .unwrap_or_else(|| panic!("path has no volume root"))
        .to_path_buf()
}

#[test]
fn worker_rejects_unc_redirected_secure_erasure_before_mutation() {
    let temp = tempfile::tempdir().unwrap();
    let target = Path::new(r"\\wcleaner-invalid.invalid\share\fixture.txt");
    let request = secure_erasure_request("op-secure-erasure-unc", target, "fingerprint");

    let output = worker_output(&request, &temp.path().join("vault"));

    assert!(output.contains(r#""status":"failed""#), "{output}");
    assert!(
        output.contains("redirected/network paths is forbidden"),
        "{output}"
    );
}

#[test]
fn worker_rejects_dangling_reparse_secure_erasure_instead_of_absent_success() {
    let temp = tempfile::tempdir().unwrap();
    let missing_target = temp.path().join("missing-junction-target");
    let junction = temp.path().join("dangling-junction");
    std::fs::create_dir(&missing_target).unwrap();
    wcleaner_windows::create_junction(&junction, &missing_target.display().to_string()).unwrap();
    std::fs::remove_dir(&missing_target).unwrap();
    let request = secure_erasure_request(
        "op-secure-erasure-dangling-reparse",
        &junction,
        "fingerprint",
    );

    let output = worker_output(&request, &temp.path().join("vault"));

    assert!(output.contains(r#""status":"failed""#), "{output}");
    assert!(output.contains("link or reparse point"), "{output}");
    assert!(
        !output.contains("already_absent"),
        "dangling reparse point must not become a successful no-op: {output}"
    );
    assert!(
        std::fs::symlink_metadata(&junction).is_ok(),
        "rejected erasure unexpectedly removed the fixture link"
    );
}

#[test]
fn worker_rejects_reparse_parent_redirect_before_review_or_mutation() {
    let temp = tempfile::tempdir().unwrap();
    let real_directory = temp.path().join("real-target-directory");
    let junction = temp.path().join("parent-junction");
    std::fs::create_dir(&real_directory).unwrap();
    let payload = real_directory.join("payload.txt");
    std::fs::write(&payload, b"must survive through redirected parent").unwrap();
    wcleaner_windows::create_junction(&junction, &real_directory.display().to_string()).unwrap();
    let redirected_target = junction.join("payload.txt");
    let request = secure_erasure_request(
        "op-secure-erasure-reparse-parent",
        &redirected_target,
        "fingerprint",
    );

    let output = worker_output(&request, &temp.path().join("vault"));

    assert!(output.contains(r#""status":"failed""#), "{output}");
    assert!(output.contains("redirected/network"), "{output}");
    assert_eq!(
        std::fs::read(&payload).unwrap(),
        b"must survive through redirected parent"
    );
}

#[test]
fn worker_rejects_unknown_device_secure_erasure_instead_of_absent_success() {
    let temp = tempfile::tempdir().unwrap();
    let letter = unavailable_drive_letter();
    let target = Path::new(&format!("{letter}:\\wcleaner-fixture\\absent.txt")).to_path_buf();
    let request =
        secure_erasure_request("op-secure-erasure-unknown-device", &target, "fingerprint");

    let output = worker_output(&request, &temp.path().join("vault"));

    assert!(output.contains(r#""status":"failed""#), "{output}");
    assert!(output.contains("ambiguous or unavailable"), "{output}");
    assert!(
        !output.contains("already_absent"),
        "unknown device must not become a successful no-op: {output}"
    );
}

#[test]
fn worker_rejects_alternate_stream_secure_erasure_before_access() {
    let temp = tempfile::tempdir().unwrap();
    let target = Path::new(&format!(
        "{}:secret-stream",
        temp.path().join("fixture.txt").display()
    ))
    .to_path_buf();
    let request =
        secure_erasure_request("op-secure-erasure-alternate-stream", &target, "fingerprint");

    let output = worker_output(&request, &temp.path().join("vault"));

    assert!(output.contains(r#""status":"failed""#), "{output}");
    assert!(output.contains("target path is ambiguous"), "{output}");
}

#[test]
fn worker_rejects_volume_root_secure_erasure_before_scanning() {
    let temp = tempfile::tempdir().unwrap();
    let target = volume_root(temp.path());
    let request = secure_erasure_request("op-secure-erasure-volume-root", &target, "fingerprint");

    let output = worker_output(&request, &temp.path().join("vault"));

    assert!(output.contains(r#""status":"failed""#), "{output}");
    assert!(output.contains("volume root"), "{output}");
}

#[test]
#[ignore = "irreversible erasure; run only in a resettable disposable fixture environment"]
fn worker_securely_deletes_only_the_exact_reviewed_disposable_tree() {
    let temp = tempfile::tempdir().unwrap();
    let selected = temp.path().join("selected-fixture-tree");
    let nested = selected.join("nested");
    let sibling = temp.path().join("negative-control.txt");
    let vault = temp.path().join("vault");
    std::fs::create_dir_all(&nested).unwrap();
    std::fs::write(nested.join("erase.txt"), b"synthetic irreversible payload").unwrap();
    std::fs::write(
        selected.join("top-level.txt"),
        b"synthetic top-level payload",
    )
    .unwrap();
    std::fs::write(&sibling, b"negative control must survive").unwrap();
    let preview = wcleaner_backup::inspect_secure_erasure_target(&selected, 1, false).unwrap();
    let request = secure_erasure_request(
        "op-secure-erasure-positive-disposable",
        &selected,
        &preview.fingerprint,
    );

    let output = worker_output(&request, &vault);

    assert!(output.contains(r#""status":"completed""#), "{output}");
    assert!(
        wcleaner_windows::secure_erasure_target_is_absent(&selected).unwrap(),
        "reviewed disposable tree survived confirmed erasure: {output}"
    );
    assert_eq!(
        std::fs::read(&sibling).unwrap(),
        b"negative control must survive"
    );
    assert!(
        !vault.join("backups").exists() && !vault.join("file-copies").exists(),
        "irreversible erasure unexpectedly created a recovery artifact"
    );
}
