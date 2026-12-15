#![cfg(windows)]

use std::io::Write;
use std::process::{Command, Stdio};
use wcleaner_core::{
    AccountScope, Approval, CleanupTarget, Module, OperationPlan, PrivilegedOperation,
    PrivilegedRequest, ScanIntensity::Safe,
};

const PACKAGE: &str = "FixtureApp_1.0.0.0_x64__fixturepub";

fn store_app_request(scope: AccountScope, operation_all_users: bool) -> PrivilegedRequest {
    let plan = OperationPlan {
        id: format!("op-store-app-scope-{scope:?}-{operation_all_users}"),
        module: Module::WindowsApps,
        account_scope: scope.clone(),
        scan_intensity: Some(Safe),
        targets: vec![CleanupTarget::StoreAppPackage {
            package_full_name: PACKAGE.into(),
            expected_identity_sha256: "identity".into(),
        }],
        requested_by_sid: "S-1-5-user".into(),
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
        operation: PrivilegedOperation::RemoveStoreAppPackage {
            operation_id: plan.id.clone(),
            package_full_name: PACKAGE.into(),
            expected_identity_sha256: "identity".into(),
            all_users: operation_all_users,
        },
        executing_user_sid: plan.requested_by_sid.clone(),
        now_epoch_seconds: 20,
        plan,
    }
}

fn worker_output(input: &str, vault: &std::path::Path) -> String {
    let mut child = Command::new(env!("CARGO_BIN_EXE_wcleaner-elevated-worker"))
        .env("WCLEANER_BACKUP_VAULT", vault)
        .stdin(Stdio::piped())
        .stdout(Stdio::piped())
        .spawn()
        .unwrap();
    child
        .stdin
        .as_mut()
        .unwrap()
        .write_all(input.as_bytes())
        .unwrap();
    let output = child.wait_with_output().unwrap();
    String::from_utf8(output.stdout).unwrap()
}

fn assert_scope_mismatch_rejected(scope: AccountScope, operation_all_users: bool) {
    let temp = tempfile::tempdir().unwrap();
    let request = store_app_request(scope, operation_all_users);
    let input = serde_json::to_string(&request).unwrap() + "\n";
    let output = worker_output(&input, &temp.path().join("vault"));
    assert!(output.contains(r#""status":"rejected""#), "{output}");
    assert!(
        output.contains("ScopeMismatch"),
        "scope mismatch must be rejected before any deployment operation: {output}"
    );
}

#[test]
fn worker_rejects_all_user_operation_inside_current_user_approval() {
    assert_scope_mismatch_rejected(AccountScope::CurrentUser, true);
}

#[test]
fn worker_rejects_current_user_operation_inside_all_user_approval() {
    assert_scope_mismatch_rejected(AccountScope::AllUsers, false);
}

#[test]
fn worker_rejects_all_user_removal_when_helper_user_differs_before_deployment() {
    let temp = tempfile::tempdir().unwrap();
    let request = store_app_request(AccountScope::AllUsers, true);
    let input = serde_json::to_string(&request).unwrap() + "\n";
    let output = worker_output(&input, &temp.path().join("vault"));
    assert!(output.contains(r#""status":"failed""#), "{output}");
    assert!(
        output.contains("requires the elevated helper to run as the same user"),
        "all-user removal must not run under a different approval-context user: {output}"
    );
}

fn store_app_reset_request(scope: AccountScope) -> PrivilegedRequest {
    let plan = OperationPlan {
        id: format!("op-store-app-reset-scope-{scope:?}"),
        module: Module::WindowsApps,
        account_scope: scope.clone(),
        scan_intensity: Some(Safe),
        targets: vec![CleanupTarget::StoreAppPackageReset {
            package_full_name: PACKAGE.into(),
            expected_identity_sha256: "identity".into(),
        }],
        requested_by_sid: "S-1-5-user".into(),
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
        operation: PrivilegedOperation::ResetStoreAppPackage {
            operation_id: plan.id.clone(),
            package_full_name: PACKAGE.into(),
            expected_identity_sha256: "identity".into(),
        },
        executing_user_sid: plan.requested_by_sid.clone(),
        now_epoch_seconds: 20,
        plan,
    }
}

#[test]
fn worker_rejects_reset_inside_all_user_approval_before_deployment() {
    let temp = tempfile::tempdir().unwrap();
    let request = store_app_reset_request(AccountScope::AllUsers);
    let input = serde_json::to_string(&request).unwrap() + "\n";
    let output = worker_output(&input, &temp.path().join("vault"));
    assert!(output.contains(r#""status":"rejected""#), "{output}");
    assert!(
        output.contains("ScopeMismatch"),
        "reset is current-user only and must not fit an all-user approval: {output}"
    );
}
