#![cfg(windows)]

#[path = "support/ipc.rs"]
mod ipc;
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
        requested_by_sid: ipc::current_user_sid(),
        created_epoch_seconds: ipc::now_epoch_seconds(),
    };
    PrivilegedRequest {
        approval: Approval {
            operation_id: plan.id.clone(),
            plan_fingerprint: plan.fingerprint(),
            account_scope: plan.account_scope.clone(),
            granted_by_sid: plan.requested_by_sid.clone(),
            expires_epoch_seconds: ipc::now_epoch_seconds() + 300,
        },
        operation: PrivilegedOperation::RemoveStoreAppPackage {
            operation_id: plan.id.clone(),
            package_full_name: PACKAGE.into(),
            expected_identity_sha256: "identity".into(),
            all_users: operation_all_users,
        },
        executing_user_sid: plan.requested_by_sid.clone(),
        now_epoch_seconds: ipc::now_epoch_seconds(),
        plan,
    }
}

fn worker_output(input: &str, vault: &std::path::Path) -> String {
    ipc::worker_output(input, vault, &[])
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
    let mut request = store_app_request(AccountScope::AllUsers, true);
    let wrong_sid = "S-1-5-21-1000000001-1000000002-1000000003-9999".to_string();
    request.plan.requested_by_sid = wrong_sid.clone();
    request.approval.granted_by_sid = wrong_sid.clone();
    request.executing_user_sid = wrong_sid;
    request.approval.plan_fingerprint = request.plan.fingerprint();
    let input = serde_json::to_string(&request).unwrap() + "\n";
    let output = worker_output(&input, &temp.path().join("vault"));
    assert!(output.contains(r#""status":"rejected""#), "{output}");
    assert!(
        output.contains("outside this authenticated session") || output.contains("WrongUser"),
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
        requested_by_sid: ipc::current_user_sid(),
        created_epoch_seconds: ipc::now_epoch_seconds(),
    };
    PrivilegedRequest {
        approval: Approval {
            operation_id: plan.id.clone(),
            plan_fingerprint: plan.fingerprint(),
            account_scope: plan.account_scope.clone(),
            granted_by_sid: plan.requested_by_sid.clone(),
            expires_epoch_seconds: ipc::now_epoch_seconds() + 300,
        },
        operation: PrivilegedOperation::ResetStoreAppPackage {
            operation_id: plan.id.clone(),
            package_full_name: PACKAGE.into(),
            expected_identity_sha256: "identity".into(),
        },
        executing_user_sid: plan.requested_by_sid.clone(),
        now_epoch_seconds: ipc::now_epoch_seconds(),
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
