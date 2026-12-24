#![cfg(windows)]

use wcleaner_core::{AccountScope, Approval, CleanupTarget, Module, OperationPlan, ScanIntensity};
use wcleaner_engine::{
    VendorUninstallExecutor, execute_forced_msi_uninstall_stage, resume_vendor_uninstall_operation,
};
use wcleaner_storage::Store;

struct ScriptedForcedMsiExecutor {
    response: serde_json::Value,
    calls: Vec<String>,
}

impl VendorUninstallExecutor for ScriptedForcedMsiExecutor {
    fn run_vendor_uninstaller(&mut self, _stable_id: &str) -> Result<serde_json::Value, String> {
        Err("test must use the forced MSI entry point".into())
    }

    fn run_forced_msi_uninstaller(&mut self, stable_id: &str) -> Result<serde_json::Value, String> {
        self.calls.push(stable_id.into());
        Ok(self.response.clone())
    }
}

fn plan(operation_id: &str) -> OperationPlan {
    OperationPlan {
        id: operation_id.into(),
        module: Module::DesktopUninstall,
        account_scope: AccountScope::Machine,
        scan_intensity: Some(ScanIntensity::Safe),
        targets: vec![CleanupTarget::InstallEntry {
            stable_id: "synthetic-msi-entry".into(),
            expected_identity_sha256: "synthetic-msi-identity".into(),
            approved_unsigned_sha256: None,
        }],
        requested_by_sid: "S-1-5-synthetic-user".into(),
        created_epoch_seconds: 1,
    }
}

fn approval(plan: &OperationPlan) -> Approval {
    Approval {
        operation_id: plan.id.clone(),
        plan_fingerprint: plan.fingerprint(),
        account_scope: plan.account_scope.clone(),
        granted_by_sid: plan.requested_by_sid.clone(),
        expires_epoch_seconds: 100,
    }
}

fn worker_response(exit_code: i32, outcome: &str, success: bool) -> serde_json::Value {
    worker_response_for("synthetic-msi-entry", exit_code, outcome, success)
}

fn worker_response_for(
    stable_id: &str,
    exit_code: i32,
    outcome: &str,
    success: bool,
) -> serde_json::Value {
    let (installer_error, installer_recovery) = match exit_code {
        1602 => (
            "windows installer operation cancelled by the user",
            "no removal success is implied; review the unchanged target before retrying",
        ),
        1618 => (
            "another windows installer operation is busy",
            "wait for the active installer to finish or reboot-recover it, then retry; do not start a parallel removal",
        ),
        1619 => (
            "windows installer package could not be opened",
            "the cached installer may be missing or unreadable; use original vendor media or a reviewed forced-scan recovery path",
        ),
        3010 => (
            "windows installer requires a restart",
            "restart before continuing cleanup; the journaled operation remains pending rather than complete",
        ),
        _ => (
            "synthetic windows installer failure",
            "review the installer log",
        ),
    };
    serde_json::json!({
        "status": "completed",
        "result": {
            "vendor_uninstallers": [{
                "stable_id": stable_id,
                "display_name": "Synthetic MSI Entry",
                "exit_code": exit_code,
                "success": success,
                "outcome": outcome,
                "windows_installer": true,
                "windows_installer_error": installer_error,
                "windows_installer_recovery": installer_recovery,
                "quiet_command": true,
            }],
            "stopped_after_failure": !success,
        }
    })
}

#[test]
fn forced_msi_busy_installer_is_journaled_as_failure_with_recovery_evidence() {
    let temp = tempfile::tempdir().unwrap();
    let mut store = Store::open(temp.path().join("history.db")).unwrap();
    let plan = plan("op-forced-msi-busy-fixture");
    let mut executor = ScriptedForcedMsiExecutor {
        response: worker_response(1618, "failed", false),
        calls: Vec::new(),
    };

    let report = execute_forced_msi_uninstall_stage(
        &mut store,
        &plan,
        &approval(&plan),
        &mut executor,
        &mut || false,
        10,
    )
    .unwrap();

    assert_eq!(executor.calls, ["synthetic-msi-entry"]);
    assert_eq!(report.completed_items, 0);
    assert_eq!(report.failed_items, 1);
    assert!(!report.pending_restart);
    assert_eq!(
        store.operation_state(&plan.id).unwrap().as_deref(),
        Some("failed")
    );
    let items = store.all_operation_items(&plan.id).unwrap();
    assert_eq!(items.len(), 1);
    assert_eq!(items[0].state, "failed");
    let payload: serde_json::Value = serde_json::from_str(&items[0].payload_json).unwrap();
    assert_eq!(payload["forced_msi"], serde_json::json!(true));
    assert!(
        payload["error"]
            .as_str()
            .is_some_and(|error| error.contains("exit code 1618")),
        "failure did not preserve the busy-installer exit code: {payload}"
    );
    assert_eq!(
        payload["observed_failure"]["windows_installer_error"].as_str(),
        Some("another windows installer operation is busy")
    );
    assert!(
        payload["observed_failure"]["windows_installer_recovery"]
            .as_str()
            .is_some_and(|hint| hint.contains("wait for the active installer")),
        "busy-installer recovery guidance was not journaled: {payload}"
    );
    assert_eq!(
        payload["result"]["vendor_uninstallers"][0]["windows_installer_error"].as_str(),
        Some("another windows installer operation is busy")
    );
}

#[test]
fn forced_msi_missing_package_failure_preserves_recovery_guidance() {
    let temp = tempfile::tempdir().unwrap();
    let mut store = Store::open(temp.path().join("history.db")).unwrap();
    let plan = plan("op-forced-msi-missing-package-fixture");
    let mut executor = ScriptedForcedMsiExecutor {
        response: worker_response(1619, "failed", false),
        calls: Vec::new(),
    };

    let report = execute_forced_msi_uninstall_stage(
        &mut store,
        &plan,
        &approval(&plan),
        &mut executor,
        &mut || false,
        10,
    )
    .unwrap();

    assert_eq!(report.completed_items, 0);
    assert_eq!(report.failed_items, 1);
    let items = store.all_operation_items(&plan.id).unwrap();
    assert_eq!(items.len(), 1);
    assert_eq!(items[0].state, "failed");
    let payload: serde_json::Value = serde_json::from_str(&items[0].payload_json).unwrap();
    assert!(
        payload["error"]
            .as_str()
            .is_some_and(|error| error.contains("exit code 1619")),
        "missing-package failure did not preserve its exit code: {payload}"
    );
    assert_eq!(
        payload["observed_failure"]["windows_installer_error"].as_str(),
        Some("windows installer package could not be opened")
    );
    assert!(
        payload["observed_failure"]["windows_installer_recovery"]
            .as_str()
            .is_some_and(|hint| hint.contains("original vendor media")),
        "missing-package recovery guidance was not journaled: {payload}"
    );
}

#[test]
fn forced_msi_restart_required_stops_at_pending_restart_with_evidence() {
    let temp = tempfile::tempdir().unwrap();
    let mut store = Store::open(temp.path().join("history.db")).unwrap();
    let plan = plan("op-forced-msi-restart-fixture");
    let mut executor = ScriptedForcedMsiExecutor {
        response: worker_response(3010, "reboot_required", true),
        calls: Vec::new(),
    };

    let report = execute_forced_msi_uninstall_stage(
        &mut store,
        &plan,
        &approval(&plan),
        &mut executor,
        &mut || false,
        10,
    )
    .unwrap();

    assert_eq!(report.completed_items, 1);
    assert_eq!(report.failed_items, 0);
    assert!(report.pending_restart);
    assert_eq!(
        store.operation_state(&plan.id).unwrap().as_deref(),
        Some("pending_restart")
    );
    let items = store.all_operation_items(&plan.id).unwrap();
    assert_eq!(items.len(), 1);
    assert_eq!(items[0].state, "completed");
    let payload: serde_json::Value = serde_json::from_str(&items[0].payload_json).unwrap();
    assert_eq!(
        payload["result"]["vendor_uninstallers"][0]["outcome"].as_str(),
        Some("reboot_required")
    );
    assert_eq!(
        payload["result"]["vendor_uninstallers"][0]["windows_installer_recovery"].as_str(),
        Some(
            "restart before continuing cleanup; the journaled operation remains pending rather than complete"
        )
    );
    assert!(
        payload["result"]["boot_time_epoch_seconds"]
            .as_u64()
            .is_some(),
        "restart checkpoint is missing boot-time evidence: {payload}"
    );
}

#[test]
fn forced_msi_unknown_outcome_fails_closed_before_cleanup() {
    let unrecognized_outcome = serde_json::json!({
        "status": "completed",
        "result": {
            "vendor_uninstallers": [{
                "stable_id": "synthetic-msi-entry",
                "exit_code": 0,
                "success": true,
                "outcome": "inconclusive",
                "windows_installer": true,
            }],
            "stopped_after_failure": false,
        }
    });
    let missing_outcome = serde_json::json!({
        "status": "completed",
        "result": {
            "vendor_uninstallers": [{
                "stable_id": "synthetic-msi-entry",
                "exit_code": 0,
                "success": true,
                "windows_installer": true,
            }],
            "stopped_after_failure": false,
        }
    });
    let missing_success = serde_json::json!({
        "status": "completed",
        "result": {
            "vendor_uninstallers": [{
                "stable_id": "synthetic-msi-entry",
                "exit_code": 0,
                "outcome": "completed",
                "windows_installer": true,
            }],
            "stopped_after_failure": false,
        }
    });

    for (case, response) in [
        ("unrecognized", unrecognized_outcome),
        ("missing-outcome", missing_outcome),
        ("missing-success", missing_success),
    ] {
        let temp = tempfile::tempdir().unwrap();
        let mut store = Store::open(temp.path().join("history.db")).unwrap();
        let operation_id = format!("op-forced-msi-{case}-outcome-fixture");
        let plan = plan(&operation_id);
        let mut executor = ScriptedForcedMsiExecutor {
            response,
            calls: Vec::new(),
        };

        let report = execute_forced_msi_uninstall_stage(
            &mut store,
            &plan,
            &approval(&plan),
            &mut executor,
            &mut || false,
            10,
        )
        .unwrap();

        assert_eq!(report.completed_items, 0, "{case} outcome completed");
        assert_eq!(report.failed_items, 1, "{case} outcome did not fail");
        assert!(!report.pending_restart);
        let items = store.all_operation_items(&plan.id).unwrap();
        assert_eq!(items.len(), 1);
        assert_eq!(items[0].state, "failed");
        let payload: serde_json::Value = serde_json::from_str(&items[0].payload_json).unwrap();
        assert!(
            payload["error"]
                .as_str()
                .is_some_and(|error| error.contains("outcome is unknown")),
            "{case} outcome was not explicit: {payload}"
        );
        assert_eq!(
            payload["observed_failure"]["outcome"].as_str(),
            Some("unknown")
        );
        assert!(
            payload["error"]
                .as_str()
                .is_some_and(|error| error.contains("manual review")),
            "{case} outcome did not require manual review: {payload}"
        );
        assert!(payload["observed_failure"]["windows_installer_recovery"].is_null());
    }
}

#[test]
fn forced_msi_user_cancellation_is_not_journaled_as_success() {
    let temp = tempfile::tempdir().unwrap();
    let mut store = Store::open(temp.path().join("history.db")).unwrap();
    let plan = plan("op-forced-msi-cancel-fixture");
    let mut executor = ScriptedForcedMsiExecutor {
        response: worker_response(1602, "cancelled", false),
        calls: Vec::new(),
    };

    let report = execute_forced_msi_uninstall_stage(
        &mut store,
        &plan,
        &approval(&plan),
        &mut executor,
        &mut || false,
        10,
    )
    .unwrap();

    assert_eq!(report.completed_items, 0);
    assert_eq!(report.failed_items, 1);
    assert!(!report.pending_restart);
    let items = store.all_operation_items(&plan.id).unwrap();
    assert_eq!(items.len(), 1);
    assert_eq!(items[0].state, "failed");
    let payload: serde_json::Value = serde_json::from_str(&items[0].payload_json).unwrap();
    assert!(
        payload["error"]
            .as_str()
            .is_some_and(|error| error.contains("exit code 1602")),
        "cancellation did not preserve its exit code: {payload}"
    );
    assert_eq!(
        payload["observed_failure"]["outcome"].as_str(),
        Some("cancelled")
    );
    assert!(
        payload["observed_failure"]["windows_installer_recovery"]
            .as_str()
            .is_some_and(|hint| hint.contains("no removal success is implied")),
        "cancellation recovery guidance was not journaled: {payload}"
    );
}

#[test]
fn resumed_forced_msi_failure_is_not_journaled_as_completion() {
    let temp = tempfile::tempdir().unwrap();
    let mut store = Store::open(temp.path().join("history.db")).unwrap();
    let mut plan = plan("op-forced-msi-resume-failure-fixture");
    plan.targets = vec![
        CleanupTarget::InstallEntry {
            stable_id: "synthetic-msi-restart-entry".into(),
            expected_identity_sha256: "synthetic-restart-identity".into(),
            approved_unsigned_sha256: None,
        },
        CleanupTarget::InstallEntry {
            stable_id: "synthetic-msi-entry".into(),
            expected_identity_sha256: "synthetic-msi-identity".into(),
            approved_unsigned_sha256: None,
        },
    ];
    let approval = approval(&plan);
    {
        let mut restart_executor = ScriptedForcedMsiExecutor {
            response: worker_response_for(
                "synthetic-msi-restart-entry",
                3010,
                "reboot_required",
                true,
            ),
            calls: Vec::new(),
        };
        let initial = execute_forced_msi_uninstall_stage(
            &mut store,
            &plan,
            &approval,
            &mut restart_executor,
            &mut || false,
            10,
        )
        .unwrap();
        assert!(initial.pending_restart);
    }

    let first_item = store
        .all_operation_items(&plan.id)
        .unwrap()
        .into_iter()
        .find(|item| item.target_json.contains("synthetic-msi-restart-entry"))
        .unwrap();
    let mut first_payload: serde_json::Value =
        serde_json::from_str(&first_item.payload_json).unwrap();
    first_payload["result"]["boot_time_epoch_seconds"] = serde_json::json!(0);
    store
        .record_item_checkpoint(
            &plan.id,
            &plan.targets[0],
            wcleaner_storage::OperationItemState::Completed,
            &first_payload,
            20,
        )
        .unwrap();

    let mut failing_executor = ScriptedForcedMsiExecutor {
        response: worker_response(1618, "failed", false),
        calls: Vec::new(),
    };
    let resumed = resume_vendor_uninstall_operation(
        &mut store,
        &plan.id,
        &approval,
        &mut failing_executor,
        &mut || false,
        30,
    )
    .unwrap();

    assert_eq!(failing_executor.calls, ["synthetic-msi-entry"]);
    assert_eq!(resumed.completed_items, 0);
    assert_eq!(resumed.failed_items, 1);
    assert!(!resumed.pending_restart);
    assert_eq!(
        store.operation_state(&plan.id).unwrap().as_deref(),
        Some("failed")
    );
    let failed_item = store
        .all_operation_items(&plan.id)
        .unwrap()
        .into_iter()
        .find(|item| item.target_json.contains("synthetic-msi-entry"))
        .unwrap();
    assert_eq!(failed_item.state, "failed");
    let payload: serde_json::Value = serde_json::from_str(&failed_item.payload_json).unwrap();
    assert_eq!(payload["forced_msi"], serde_json::json!(true));
    assert_eq!(
        payload["observed_failure"]["windows_installer_error"].as_str(),
        Some("another windows installer operation is busy")
    );
    assert!(
        payload["error"]
            .as_str()
            .is_some_and(|error| error.contains("exit code 1618")),
        "resumed failure did not preserve the busy-installer exit code: {payload}"
    );
}
