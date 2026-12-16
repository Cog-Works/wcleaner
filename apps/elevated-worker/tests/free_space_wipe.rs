#![cfg(windows)]

#[path = "support/ipc.rs"]
mod ipc;

use std::path::Path;
use std::process::Command;
use wcleaner_core::{
    AccountScope, Approval, CleanupTarget, Module, OperationPlan, PrivilegedOperation,
    PrivilegedRequest, ScanIntensity::Safe,
};

fn system_drive() -> String {
    std::env::var("SystemDrive").unwrap_or_else(|_| "C:".into())
}

fn free_space_request(drive: &str, min_free_bytes: u64) -> PrivilegedRequest {
    let now = ipc::now_epoch_seconds();
    let unique = std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .unwrap()
        .as_nanos();
    let plan = OperationPlan {
        id: format!("op-free-space-worker-test-{}-{unique}", std::process::id()),
        module: Module::PermanentErasure,
        account_scope: AccountScope::Machine,
        scan_intensity: Some(Safe),
        targets: vec![CleanupTarget::FreeSpaceWipe {
            drive: drive.into(),
            passes: 1,
            max_fill_bytes: Some(1024 * 1024),
            min_free_bytes,
            allow_removable: false,
        }],
        requested_by_sid: ipc::current_user_sid(),
        created_epoch_seconds: now,
    };
    PrivilegedRequest {
        approval: Approval {
            operation_id: plan.id.clone(),
            plan_fingerprint: plan.fingerprint(),
            account_scope: plan.account_scope.clone(),
            granted_by_sid: plan.requested_by_sid.clone(),
            expires_epoch_seconds: now + 300,
        },
        operation: PrivilegedOperation::WipeFreeSpace {
            operation_id: plan.id.clone(),
            drive: drive.into(),
            passes: 1,
            max_fill_bytes: Some(1024 * 1024),
            min_free_bytes,
            allow_removable: false,
        },
        executing_user_sid: plan.requested_by_sid.clone(),
        now_epoch_seconds: now,
        plan,
    }
}

fn worker_output(request: &PrivilegedRequest, vault: &Path) -> String {
    let input = serde_json::to_string(request).unwrap() + "\n";
    ipc::worker_output(&input, vault, &[])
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
fn worker_rejects_zero_margin_before_volume_access() {
    let temp = tempfile::tempdir().unwrap();
    let request = free_space_request("Z:", 0);

    let output = worker_output(&request, &temp.path().join("vault"));

    assert!(output.contains(r#""status":"rejected""#), "{output}");
    assert!(
        output.contains("TargetOutsidePlan"),
        "zero margin must fail typed request validation before volume access: {output}"
    );
}

#[test]
fn worker_low_space_preflight_stops_before_workspace_or_fill_creation() {
    let temp = tempfile::tempdir().unwrap();
    let request = free_space_request(&system_drive(), u64::MAX / 2);

    let output = worker_output(&request, &temp.path().join("vault"));
    let (cancel_path, progress_path) =
        wcleaner_windows::free_space_wipe_state_paths(&request.plan.id);
    let _ = std::fs::remove_file(&cancel_path);
    let _ = std::fs::remove_file(&progress_path);

    assert!(output.contains(r#""status":"failed""#), "{output}");
    assert!(
        output.contains("insufficient free space"),
        "worker must enforce its own low-space preflight: {output}"
    );
    assert!(
        !output.contains(r#""status":"completed""#),
        "low-space refusal must not report success: {output}"
    );
}

#[test]
fn worker_refuses_preexisting_progress_state_without_replacing_it() {
    let temp = tempfile::tempdir().unwrap();
    let request = free_space_request(&system_drive(), u64::MAX / 2);
    let (_cancel_path, progress_path) =
        wcleaner_windows::free_space_wipe_state_paths(&request.plan.id);
    std::fs::write(&progress_path, b"foreign progress state must survive").unwrap();

    let output = worker_output(&request, &temp.path().join("vault"));

    assert!(output.contains(r#""status":"failed""#), "{output}");
    assert!(
        output.contains("progress state"),
        "worker must fail closed rather than replacing ambiguous progress state: {output}"
    );
    assert_eq!(
        std::fs::read(&progress_path).unwrap(),
        b"foreign progress state must survive"
    );
    let _ = std::fs::remove_file(&progress_path);
}

#[test]
fn worker_preserves_cancellation_marker_written_before_worker_start() {
    let temp = tempfile::tempdir().unwrap();
    let request = free_space_request(&system_drive(), u64::MAX / 2);
    let (cancel_path, progress_path) =
        wcleaner_windows::free_space_wipe_state_paths(&request.plan.id);
    std::fs::write(&cancel_path, "cancelled\n").unwrap();

    let output = worker_output(&request, &temp.path().join("vault"));

    let marker_survived = cancel_path.exists();
    let _ = std::fs::remove_file(&cancel_path);
    let _ = std::fs::remove_file(&progress_path);
    assert!(
        marker_survived,
        "worker discarded a cancellation marker written before it started: {output}"
    );
    assert!(
        output.contains(r#""status":"failed""#) || output.contains(r#""cancelled":true"#),
        "a pre-start cancellation or safety preflight must not report wipe success: {output}"
    );
}

#[test]
fn worker_rejects_substituted_drive_alias_before_free_space_mutation() {
    let temp = tempfile::tempdir().unwrap();
    let backing = temp.path().join("backing-directory");
    std::fs::create_dir(&backing).unwrap();
    let Some(subst) = SubstDrive::mount(&backing) else {
        eprintln!("subst is unavailable in this test environment");
        return;
    };
    let request = free_space_request(&subst.drive, u64::MAX / 2);

    let output = worker_output(&request, &temp.path().join("vault"));
    let (cancel_path, progress_path) =
        wcleaner_windows::free_space_wipe_state_paths(&request.plan.id);
    let _ = std::fs::remove_file(&cancel_path);
    let _ = std::fs::remove_file(&progress_path);

    assert!(output.contains(r#""status":"failed""#), "{output}");
    assert!(
        output.contains("redirected or substituted"),
        "worker must reject DOS-device aliases rather than treating them as volume roots: {output}"
    );
    assert!(
        !backing.join("WCleanerWipeTemp").exists(),
        "rejected alias created a wipe workspace"
    );
}
