use std::collections::VecDeque;

use wcleaner_core::restore_point::{
    APPLICATION_UNINSTALL_RESTORE_POINT_TYPE, BEGIN_SYSTEM_CHANGE_EVENT_TYPE,
    RestorePointApiReceipt, RestorePointCreationReport, RestorePointInventoryEntry,
    RestorePointRequestStatus, assess_restore_point_creation,
};
use wcleaner_core::{AccountScope, Approval, CleanupTarget, Module, OperationPlan, ScanIntensity};
use wcleaner_engine::{
    EngineError, RestorePointExecutor, RestorePointFallbackPolicy, VendorUninstallExecutionOptions,
    VendorUninstallExecutor, VendorUninstallMode, execute_vendor_uninstall_with_restore_preflight,
    reconcile_startup, resume_vendor_uninstall_operation,
};
use wcleaner_storage::{OperationState, Store};

struct ScriptedExecutor {
    restore_responses: VecDeque<Result<serde_json::Value, String>>,
    vendor_calls: usize,
}

impl RestorePointExecutor for ScriptedExecutor {
    fn create_restore_point(&mut self) -> Result<serde_json::Value, String> {
        self.restore_responses
            .pop_front()
            .expect("test must script every restore-point request")
    }
}

impl VendorUninstallExecutor for ScriptedExecutor {
    fn run_vendor_uninstaller(&mut self, _stable_id: &str) -> Result<serde_json::Value, String> {
        self.vendor_calls += 1;
        Ok(
            serde_json::json!({"result":{"vendor_uninstallers":[{"outcome":"completed","success":true}]}}),
        )
    }
}

fn plan(id: &str) -> OperationPlan {
    OperationPlan {
        id: id.into(),
        module: Module::DesktopUninstall,
        account_scope: AccountScope::CurrentUser,
        scan_intensity: Some(ScanIntensity::Safe),
        targets: vec![CleanupTarget::InstallEntry {
            stable_id: "synthetic-install".into(),
            expected_identity_sha256: "synthetic-identity".into(),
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

fn report(status: RestorePointRequestStatus, sequence_number: i64) -> RestorePointCreationReport {
    let verified = status == RestorePointRequestStatus::VerifiedNew;
    let reused = status == RestorePointRequestStatus::ReusedExisting;
    RestorePointCreationReport {
        status,
        protection_created: verified,
        verified_enumerated: verified,
        sequence_number,
        begin_status: 0,
        end_status: 0,
        description: "WCleaner operation synthetic".into(),
        sequence_existed_before: Some(reused),
        exact_match_after: verified || reused,
        matched_description: verified || reused,
        matched_restore_point_type: verified || reused,
        matched_event_type: verified || reused,
        before_count: Some(if reused { 1 } else { 0 }),
        after_count: Some(1),
        enumeration_attempts: 1,
        enumeration_error: None,
    }
}

fn inventory_entry(description: &str, sequence_number: u32) -> RestorePointInventoryEntry {
    RestorePointInventoryEntry {
        description: description.into(),
        restore_point_type: APPLICATION_UNINSTALL_RESTORE_POINT_TYPE,
        event_type: BEGIN_SYSTEM_CHANGE_EVENT_TYPE,
        sequence_number,
        creation_time: "20261215120000.000000-000".into(),
    }
}

fn assessed_response(
    description: &str,
    sequence_number: i64,
    before: &[RestorePointInventoryEntry],
    after: &[RestorePointInventoryEntry],
) -> serde_json::Value {
    completed_response(assess_restore_point_creation(
        description,
        RestorePointApiReceipt {
            sequence_number,
            begin_status: 0,
            end_status: 0,
        },
        Some(before),
        Some(after),
        1,
        None,
    ))
}

fn completed_response(report: RestorePointCreationReport) -> serde_json::Value {
    serde_json::json!({
        "status": "completed",
        "result": {
            "restore_point": report,
        },
    })
}

fn execute_once(
    store: &mut Store,
    operation_id: &str,
    executor: &mut ScriptedExecutor,
    fallback_policy: RestorePointFallbackPolicy,
) -> Result<wcleaner_engine::VendorUninstallWithRestorePointReport, EngineError> {
    let plan = plan(operation_id);
    execute_vendor_uninstall_with_restore_preflight(
        store,
        &plan,
        &approval(&plan),
        executor,
        &mut || false,
        2,
        VendorUninstallExecutionOptions {
            mode: VendorUninstallMode::Interactive,
            restore_point_fallback: fallback_policy,
        },
    )
}

fn restore_preflight_evidence(store: &Store, operation_id: &str) -> serde_json::Value {
    let entries = store.operation_journal_entries(operation_id).unwrap();
    let entry = entries
        .iter()
        .find(|entry| entry.transition == "evidence:restore_point_preflight")
        .unwrap_or_else(|| panic!("missing restore-point evidence in journal: {entries:?}"));
    serde_json::from_str(&entry.payload_json).unwrap()
}

fn assert_restore_preflight_evidence(store: &Store, operation_id: &str) {
    let _ = restore_preflight_evidence(store, operation_id);
}

#[test]
fn verified_new_restore_point_allows_journaled_vendor_execution() {
    let temp = tempfile::tempdir().unwrap();
    let mut store = Store::open(temp.path().join("history.db")).unwrap();
    let description = "WCleaner operation op-restore-verified";
    let after = [inventory_entry(description, 41)];
    let mut executor = ScriptedExecutor {
        restore_responses: VecDeque::from([Ok(assessed_response(description, 41, &[], &after))]),
        vendor_calls: 0,
    };

    let outcome = execute_once(
        &mut store,
        "op-restore-verified",
        &mut executor,
        RestorePointFallbackPolicy::RequireVerifiedNew,
    )
    .unwrap();

    assert_eq!(executor.vendor_calls, 1);
    assert_eq!(outcome.vendor.completed_items, 1);
    assert_eq!(
        outcome.restore_point["status"],
        serde_json::json!("verified_new")
    );
    assert_eq!(
        outcome.restore_point["protection_created"],
        serde_json::json!(true)
    );
    assert_eq!(
        outcome.restore_point["explicit_fallback"],
        serde_json::json!(false)
    );
    assert_eq!(
        store
            .operation_state("op-restore-verified")
            .unwrap()
            .as_deref(),
        Some("completed")
    );
    assert!(
        store
            .all_operation_items("op-restore-verified")
            .unwrap()
            .iter()
            .all(|item| item.state == "completed")
    );
    let evidence = restore_preflight_evidence(&store, "op-restore-verified");
    assert_eq!(evidence["protection_created"], serde_json::json!(true));
    assert_eq!(evidence["explicit_fallback"], serde_json::json!(false));
}

#[test]
fn an_uninstall_without_a_restore_point_asks_for_none_and_says_so() {
    let temp = tempfile::tempdir().unwrap();
    let mut store = Store::open(temp.path().join("history.db")).unwrap();
    // No scripted response: asking for a restore point would panic.
    let mut executor = ScriptedExecutor {
        restore_responses: VecDeque::new(),
        vendor_calls: 0,
    };
    let outcome = execute_once(
        &mut store,
        "op-restore-not-requested",
        &mut executor,
        RestorePointFallbackPolicy::NotRequested,
    )
    .unwrap();
    assert_eq!(executor.vendor_calls, 1);
    assert_eq!(outcome.vendor.completed_items, 1);
    assert_eq!(outcome.restore_point["status"], "not_requested");
    let evidence = restore_preflight_evidence(&store, "op-restore-not-requested");
    assert_eq!(evidence["protection_created"], serde_json::json!(false));
    assert_eq!(evidence["report"]["status"], "not_requested");
}

#[test]
fn disabled_system_protection_is_journaled_without_vendor_execution() {
    let temp = tempfile::tempdir().unwrap();
    let mut store = Store::open(temp.path().join("history.db")).unwrap();
    let mut executor = ScriptedExecutor {
        restore_responses: VecDeque::from([Ok(serde_json::json!({
            "status": "failed",
            "detail": "restore point begin returned status 1058 (system restore disabled)",
        }))]),
        vendor_calls: 0,
    };

    let error = execute_once(
        &mut store,
        "op-restore-disabled",
        &mut executor,
        RestorePointFallbackPolicy::RequireVerifiedNew,
    )
    .unwrap_err();

    assert!(
        matches!(error, EngineError::RestorePointUnavailable(_)),
        "unexpected error: {error}"
    );
    assert!(error.to_string().contains("1058"), "{error}");
    assert_eq!(executor.vendor_calls, 0);
    assert_eq!(
        store
            .operation_state("op-restore-disabled")
            .unwrap()
            .as_deref(),
        Some("failed"),
        "the refused preflight must be journaled as a failed, unmutated operation"
    );
    assert_restore_preflight_evidence(&store, "op-restore-disabled");
}

#[test]
fn disabled_system_protection_runs_only_with_explicit_fallback() {
    let temp = tempfile::tempdir().unwrap();
    let mut store = Store::open(temp.path().join("history.db")).unwrap();
    let mut executor = ScriptedExecutor {
        restore_responses: VecDeque::from([Ok(serde_json::json!({
            "status": "failed",
            "detail": "restore point begin returned status 1058 (system restore disabled)",
        }))]),
        vendor_calls: 0,
    };

    let outcome = execute_once(
        &mut store,
        "op-restore-disabled-fallback",
        &mut executor,
        RestorePointFallbackPolicy::AllowUnavailableExplicitly,
    )
    .unwrap();

    assert_eq!(executor.vendor_calls, 1);
    assert_eq!(
        outcome.restore_point["status"],
        serde_json::json!("unavailable")
    );
    assert_eq!(
        outcome.restore_point["protection_created"],
        serde_json::json!(false)
    );
    assert_eq!(
        outcome.restore_point["explicit_fallback"],
        serde_json::json!(true)
    );
    let evidence = restore_preflight_evidence(&store, "op-restore-disabled-fallback");
    assert_eq!(evidence["explicit_fallback"], serde_json::json!(true));
    assert!(
        evidence["detail"]
            .as_str()
            .unwrap_or_default()
            .contains("1058"),
        "fallback evidence must preserve the disabled-system-protection detail: {evidence}"
    );
}

#[test]
fn restore_point_api_failure_stops_unattended_work() {
    let temp = tempfile::tempdir().unwrap();
    let mut store = Store::open(temp.path().join("history.db")).unwrap();
    let mut executor = ScriptedExecutor {
        restore_responses: VecDeque::from([Ok(serde_json::json!({
            "status": "failed",
            "detail": "restore point begin returned status 1460 (system restore timed out)",
        }))]),
        vendor_calls: 0,
    };

    let error = execute_once(
        &mut store,
        "op-restore-api-failure",
        &mut executor,
        RestorePointFallbackPolicy::RequireVerifiedNew,
    )
    .unwrap_err();

    assert!(
        matches!(error, EngineError::RestorePointUnavailable(_)),
        "unexpected error: {error}"
    );
    assert!(error.to_string().contains("timed out"), "{error}");
    assert_eq!(executor.vendor_calls, 0);
    assert_eq!(
        store
            .operation_state("op-restore-api-failure")
            .unwrap()
            .as_deref(),
        Some("failed")
    );
    assert_restore_preflight_evidence(&store, "op-restore-api-failure");
}

#[test]
fn repeated_throttled_request_is_reused_and_does_not_count_as_new_protection() {
    let temp = tempfile::tempdir().unwrap();
    let mut store = Store::open(temp.path().join("history.db")).unwrap();
    let first_description = "WCleaner operation op-restore-first";
    let repeat_description = "WCleaner operation op-restore-repeat";
    let first_after = [inventory_entry(first_description, 50)];
    let throttled_inventory = [inventory_entry(first_description, 50)];
    let mut executor = ScriptedExecutor {
        restore_responses: VecDeque::from([
            Ok(assessed_response(first_description, 50, &[], &first_after)),
            Ok(assessed_response(
                repeat_description,
                50,
                &throttled_inventory,
                &throttled_inventory,
            )),
        ]),
        vendor_calls: 0,
    };

    execute_once(
        &mut store,
        "op-restore-first",
        &mut executor,
        RestorePointFallbackPolicy::RequireVerifiedNew,
    )
    .unwrap();
    assert_eq!(executor.vendor_calls, 1);

    let error = execute_once(
        &mut store,
        "op-restore-repeat",
        &mut executor,
        RestorePointFallbackPolicy::RequireVerifiedNew,
    )
    .unwrap_err();

    assert!(
        matches!(error, EngineError::RestorePointUnavailable(_)),
        "unexpected error: {error}"
    );
    assert!(error.to_string().contains("reused"), "{error}");
    assert_eq!(
        executor.vendor_calls, 1,
        "the reused throttled sequence must not unlock a second mutation"
    );
    assert_eq!(
        store
            .operation_state("op-restore-repeat")
            .unwrap()
            .as_deref(),
        Some("failed")
    );
    assert_restore_preflight_evidence(&store, "op-restore-repeat");
}

#[test]
fn unverified_protection_stops_by_default_and_runs_only_with_explicit_fallback() {
    let temp = tempfile::tempdir().unwrap();
    let mut store = Store::open(temp.path().join("history.db")).unwrap();
    let mut refused_executor = ScriptedExecutor {
        restore_responses: VecDeque::from([Ok(assessed_response(
            "WCleaner operation op-restore-unverified-refused",
            60,
            &[],
            &[],
        ))]),
        vendor_calls: 0,
    };
    let error = execute_once(
        &mut store,
        "op-restore-unverified-refused",
        &mut refused_executor,
        RestorePointFallbackPolicy::RequireVerifiedNew,
    )
    .unwrap_err();
    assert!(
        matches!(error, EngineError::RestorePointUnavailable(_)),
        "unexpected error: {error}"
    );
    assert_eq!(refused_executor.vendor_calls, 0);

    let mut fallback_executor = ScriptedExecutor {
        restore_responses: VecDeque::from([Ok(assessed_response(
            "WCleaner operation op-restore-unverified-fallback",
            61,
            &[],
            &[],
        ))]),
        vendor_calls: 0,
    };
    let outcome = execute_once(
        &mut store,
        "op-restore-unverified-fallback",
        &mut fallback_executor,
        RestorePointFallbackPolicy::AllowUnavailableExplicitly,
    )
    .unwrap();

    assert_eq!(fallback_executor.vendor_calls, 1);
    assert_eq!(
        outcome.restore_point["status"],
        serde_json::json!("requested_unverified")
    );
    assert_eq!(
        outcome.restore_point["protection_created"],
        serde_json::json!(false)
    );
    assert_eq!(
        outcome.restore_point["explicit_fallback"],
        serde_json::json!(true)
    );
    let evidence = restore_preflight_evidence(&store, "op-restore-unverified-fallback");
    assert_eq!(evidence["protection_created"], serde_json::json!(false));
    assert_eq!(evidence["explicit_fallback"], serde_json::json!(true));
}

#[test]
fn explicit_fallback_never_covers_worker_boundary_rejection() {
    let temp = tempfile::tempdir().unwrap();
    let mut store = Store::open(temp.path().join("history.db")).unwrap();
    let mut executor = ScriptedExecutor {
        restore_responses: VecDeque::from([Ok(serde_json::json!({
            "status": "rejected",
            "detail": "privileged request failed validation",
        }))]),
        vendor_calls: 0,
    };

    let error = execute_once(
        &mut store,
        "op-restore-boundary-rejected",
        &mut executor,
        RestorePointFallbackPolicy::AllowUnavailableExplicitly,
    )
    .unwrap_err();

    assert!(
        matches!(error, EngineError::RestorePointBoundary(_)),
        "unexpected error: {error}"
    );
    assert_eq!(executor.vendor_calls, 0);
    assert_eq!(
        store
            .operation_state("op-restore-boundary-rejected")
            .unwrap()
            .as_deref(),
        Some("failed")
    );
    assert_restore_preflight_evidence(&store, "op-restore-boundary-rejected");
}

#[test]
fn explicit_fallback_never_covers_restore_point_transport_failure() {
    let temp = tempfile::tempdir().unwrap();
    let mut store = Store::open(temp.path().join("history.db")).unwrap();
    let mut executor = ScriptedExecutor {
        restore_responses: VecDeque::from([Err(
            "worker exited before answering restore-point request".into(),
        )]),
        vendor_calls: 0,
    };

    let error = execute_once(
        &mut store,
        "op-restore-transport-failure",
        &mut executor,
        RestorePointFallbackPolicy::AllowUnavailableExplicitly,
    )
    .unwrap_err();

    assert!(
        matches!(error, EngineError::RestorePointBoundary(_)),
        "unexpected error: {error}"
    );
    assert_eq!(executor.vendor_calls, 0);
    assert_eq!(
        store
            .operation_state("op-restore-transport-failure")
            .unwrap()
            .as_deref(),
        Some("failed")
    );
    let evidence = restore_preflight_evidence(&store, "op-restore-transport-failure");
    assert_eq!(evidence["boundary_failure"], serde_json::json!(true));
    assert_eq!(evidence["explicit_fallback"], serde_json::json!(false));
}

#[test]
fn inconsistent_claim_of_new_protection_is_not_fallback_eligible() {
    let temp = tempfile::tempdir().unwrap();
    let mut store = Store::open(temp.path().join("history.db")).unwrap();
    let mut inconsistent = report(RestorePointRequestStatus::RequestedUnverified, 62);
    inconsistent.protection_created = true;
    inconsistent.verified_enumerated = true;
    let mut executor = ScriptedExecutor {
        restore_responses: VecDeque::from([Ok(completed_response(inconsistent))]),
        vendor_calls: 0,
    };

    let error = execute_once(
        &mut store,
        "op-restore-inconsistent-claim",
        &mut executor,
        RestorePointFallbackPolicy::AllowUnavailableExplicitly,
    )
    .unwrap_err();

    assert!(
        matches!(error, EngineError::RestorePointBoundary(_)),
        "unexpected error: {error}"
    );
    assert!(error.to_string().contains("inconsistent"), "{error}");
    assert_eq!(executor.vendor_calls, 0);
    assert_eq!(
        store
            .operation_state("op-restore-inconsistent-claim")
            .unwrap()
            .as_deref(),
        Some("failed")
    );
    assert_restore_preflight_evidence(&store, "op-restore-inconsistent-claim");
}

#[test]
fn crash_before_restore_preflight_evidence_cannot_resume_vendor_execution() {
    let temp = tempfile::tempdir().unwrap();
    let mut store = Store::open(temp.path().join("history.db")).unwrap();
    let operation = plan("op-restore-crash-before-evidence");
    store
        .record_operation(&operation, OperationState::Running, 1)
        .unwrap();
    let recovered = reconcile_startup(&mut store, 2).unwrap();
    assert_eq!(recovered.len(), 1);
    assert_eq!(
        store.operation_state(&operation.id).unwrap().as_deref(),
        Some("interrupted")
    );

    let mut executor = ScriptedExecutor {
        restore_responses: VecDeque::new(),
        vendor_calls: 0,
    };
    let error = resume_vendor_uninstall_operation(
        &mut store,
        &operation.id,
        &approval(&operation),
        &mut executor,
        &mut || false,
        3,
    )
    .unwrap_err();

    assert!(
        matches!(error, EngineError::InvalidResumeState(_)),
        "unexpected error: {error}"
    );
    assert!(
        error.to_string().contains("restore point preflight"),
        "unexpected error: {error}"
    );
    assert_eq!(executor.vendor_calls, 0);
}

#[test]
fn crash_after_refused_restore_preflight_cannot_resume_vendor_execution() {
    let temp = tempfile::tempdir().unwrap();
    let mut store = Store::open(temp.path().join("history.db")).unwrap();
    let operation = plan("cli-vendor-uninstall-crash-after-refusal");
    store
        .record_operation(&operation, OperationState::Running, 1)
        .unwrap();
    store
        .record_operation_evidence(
            &operation.id,
            "restore_point_preflight",
            &serde_json::json!({
                "stage": "restore_point_preflight",
                "protection_created": false,
                "boundary_failure": false,
                "explicit_fallback": false,
                "mutation_started": false,
            }),
            2,
        )
        .unwrap();
    reconcile_startup(&mut store, 3).unwrap();

    let mut executor = ScriptedExecutor {
        restore_responses: VecDeque::new(),
        vendor_calls: 0,
    };
    let error = resume_vendor_uninstall_operation(
        &mut store,
        &operation.id,
        &approval(&operation),
        &mut executor,
        &mut || false,
        4,
    )
    .unwrap_err();

    assert!(
        matches!(error, EngineError::InvalidResumeState(_)),
        "unexpected error: {error}"
    );
    assert_eq!(executor.vendor_calls, 0);
}

#[test]
fn crash_after_verified_restore_preflight_can_resume_vendor_execution() {
    let temp = tempfile::tempdir().unwrap();
    let mut store = Store::open(temp.path().join("history.db")).unwrap();
    let operation = plan("cli-vendor-uninstall-crash-after-evidence");
    store
        .record_operation(&operation, OperationState::Running, 1)
        .unwrap();
    store
        .record_operation_evidence(
            &operation.id,
            "restore_point_preflight",
            &serde_json::json!({
                "stage": "restore_point_preflight",
                "protection_created": true,
                "boundary_failure": false,
                "explicit_fallback": false,
                "mutation_started": false,
            }),
            2,
        )
        .unwrap();
    let recovered = reconcile_startup(&mut store, 3).unwrap();
    assert_eq!(recovered.len(), 1);

    let mut executor = ScriptedExecutor {
        restore_responses: VecDeque::new(),
        vendor_calls: 0,
    };
    let report = resume_vendor_uninstall_operation(
        &mut store,
        &operation.id,
        &approval(&operation),
        &mut executor,
        &mut || false,
        4,
    )
    .unwrap();

    assert_eq!(report.completed_items, 1);
    assert_eq!(executor.vendor_calls, 1);
    assert_eq!(
        store.operation_state(&operation.id).unwrap().as_deref(),
        Some("completed")
    );
}
