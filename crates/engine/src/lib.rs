pub mod browser;
pub mod hunter;
pub mod traced;
pub mod windows_tools;

use serde::Serialize;
use thiserror::Error;
use wcleaner_core::{
    AccountScope, Approval, ApprovalError, CleanupTarget, OperationPlan, PrivilegedOperation,
    PrivilegedRequest,
};
use wcleaner_storage::{OperationItemState, OperationState, StorageError, Store};

#[derive(Debug, Error)]
pub enum EngineError {
    #[error("approval rejected: {0:?}")]
    Approval(ApprovalError),
    #[error("operation is missing: {0}")]
    MissingOperation(String),
    #[error("operation cannot resume from state: {0}")]
    InvalidResumeState(String),
    #[error("restore point preflight failed; uninstall was not started: {0}")]
    RestorePointUnavailable(String),
    #[error("restore point worker boundary failed; uninstall was not started: {0}")]
    RestorePointBoundary(String),
    #[error(transparent)]
    Storage(#[from] StorageError),
}

#[derive(Clone, Debug, Eq, PartialEq, Serialize)]
pub struct ExecutionReport {
    pub operation_id: String,
    pub completed_items: usize,
    pub failed_items: usize,
    pub cancelled: bool,
    pub pending_restart: bool,
}

struct WindowsDiskSpaceProbe;

impl wcleaner_backup::DiskSpaceProbe for WindowsDiskSpaceProbe {
    fn ensure_free_space(
        &self,
        vault: &std::path::Path,
        required_bytes: u64,
    ) -> Result<(), String> {
        wcleaner_windows::ensure_free_space(vault, required_bytes)
            .map_err(|error| error.to_string())?;
        Ok(())
    }
}

pub struct QuarantineExecutor<'a> {
    pub vault: &'a std::path::Path,
    pub operation_id: &'a str,
    pub now_epoch_seconds: u64,
}

impl ItemExecutor for QuarantineExecutor<'_> {
    fn execute(&mut self, target: &CleanupTarget) -> Result<serde_json::Value, String> {
        if matches!(target, CleanupTarget::JunkFile { .. }) {
            let operation =
                privileged_delete_operation_for_target(self.operation_id, target, false)?;
            let response = wcleaner_backup::junk_delete::respond(&operation);
            return if response["status"] == "completed" {
                Ok(response)
            } else {
                Err(response.to_string())
            };
        }
        let path = match target {
            CleanupTarget::File { path } | CleanupTarget::Directory { path } => path,
            _ => return Err("quarantine executor supports file and directory targets only".into()),
        };
        if !std::path::Path::new(path).exists() {
            return Ok(serde_json::json!({
                "status": "already_absent",
                "path": path,
            }));
        }
        let removal = wcleaner_backup::remove_recoverably(
            std::path::Path::new(path),
            target,
            wcleaner_backup::RecoverableRemovalContext {
                vault: self.vault,
                operation_id: self.operation_id,
                now_epoch_seconds: self.now_epoch_seconds,
                disk_space_probe: &WindowsDiskSpaceProbe,
                security_io: Some(&wcleaner_windows::WindowsSecurityMetadataIo),
                recycle_bin: Some(&wcleaner_windows::WindowsRecycleBinIo),
            },
        )
        .map_err(|error| error.to_string())?;
        match removal {
            wcleaner_backup::RecoverableRemoval::Vault { manifest } => {
                serde_json::to_value(&manifest).map_err(|error| error.to_string())
            }
            recycled => serde_json::to_value(&recycled).map_err(|error| error.to_string()),
        }
    }
}

pub struct ElevatedItemExecutor {
    session: wcleaner_windows::ElevatedIpcSession,
    plan: OperationPlan,
    approval: Approval,
    now_epoch_seconds: u64,
}

impl ElevatedItemExecutor {
    pub fn connect(
        plan: &OperationPlan,
        approval: &Approval,
        now_epoch_seconds: u64,
    ) -> Result<Self, String> {
        Self::connect_with_error(plan, approval, now_epoch_seconds)
            .map_err(|error| error.to_string())
    }

    pub fn connect_with_error(
        plan: &OperationPlan,
        approval: &Approval,
        now_epoch_seconds: u64,
    ) -> Result<Self, wcleaner_windows::ElevatedIpcError> {
        let session = wcleaner_windows::launch_authenticated_worker_session(plan)?;
        Ok(Self {
            session,
            plan: plan.clone(),
            approval: approval.clone(),
            now_epoch_seconds,
        })
    }

    pub fn run_reviewed_cleanup(
        &mut self,
        store: &mut Store,
        resume: bool,
        cancelled: impl FnMut() -> bool,
        mut progress: impl FnMut(usize),
    ) -> Result<wcleaner_cleanup::Report, String> {
        let sid = wcleaner_windows::current_user_sid().ok_or("current user unavailable")?;
        let now = std::time::SystemTime::now()
            .duration_since(std::time::UNIX_EPOCH)
            .map_err(|e| e.to_string())?
            .as_secs();
        let execution = wcleaner_cleanup::Execution {
            plan: &self.plan,
            approval: &self.approval,
            user_sid: &sid,
            now,
            boot: wcleaner_windows::approximate_boot_time_epoch_seconds(),
        };
        execution
            .run(store, resume, cancelled, |index| {
                progress(index + 1);
                let request = PrivilegedRequest {
                    plan: self.plan.clone(),
                    approval: self.approval.clone(),
                    executing_user_sid: sid.clone(),
                    now_epoch_seconds: now,
                    operation: PrivilegedOperation::ApplyReviewedLeftover {
                        operation_id: self.plan.id.clone(),
                        index,
                    },
                };
                let Ok(response) = self.session.send_request(&request) else {
                    return Ok(wcleaner_backup::reviewed::Outcome::Interrupted);
                };
                if response["status"] != "completed" {
                    return Err(response["detail"]
                        .as_str()
                        .unwrap_or("worker refused cleanup")
                        .into());
                }
                Ok(serde_json::from_value(response["result"].clone())
                    .unwrap_or(wcleaner_backup::reviewed::Outcome::Interrupted))
            })
            .map_err(|e| e.to_string())
    }

    pub fn create_restore_point(&mut self) -> Result<serde_json::Value, String> {
        let request = PrivilegedRequest {
            plan: self.plan.clone(),
            approval: self.approval.clone(),
            operation: PrivilegedOperation::CreateRestorePoint {
                operation_id: self.plan.id.clone(),
            },
            executing_user_sid: self.plan.requested_by_sid.clone(),
            now_epoch_seconds: self.now_epoch_seconds,
        };
        let response = self
            .session
            .send_request(&request)
            .map_err(|error| error.to_string())?;
        Ok(response)
    }

    pub fn launch_windows_tool(
        &mut self,
        spec: &wcleaner_core::windows_tools::WindowsToolLaunchSpec,
    ) -> Result<serde_json::Value, String> {
        if !self.plan.targets.iter().any(|target| {
            matches!(
                target,
                CleanupTarget::WindowsToolLaunch {
                    spec: approved_spec
                } if approved_spec == spec
            )
        }) {
            return Err(
                "Windows tool launch plan does not contain the requested typed tool target".into(),
            );
        }
        let request = PrivilegedRequest {
            plan: self.plan.clone(),
            approval: self.approval.clone(),
            operation: PrivilegedOperation::LaunchWindowsTool {
                operation_id: self.plan.id.clone(),
                spec: spec.clone(),
            },
            executing_user_sid: self.plan.requested_by_sid.clone(),
            now_epoch_seconds: self.now_epoch_seconds,
        };
        let response = self
            .session
            .send_request(&request)
            .map_err(|error| error.to_string())?;
        if response.get("status").and_then(serde_json::Value::as_str) == Some("completed") {
            Ok(response)
        } else {
            Err(format!("Windows tool launch failed: {response}"))
        }
    }

    pub fn run_vendor_uninstaller(&mut self, stable_id: &str) -> Result<serde_json::Value, String> {
        self.run_install_entry_operation(false, stable_id, false)
    }

    pub fn run_vendor_uninstaller_preferring_quiet(
        &mut self,
        stable_id: &str,
    ) -> Result<serde_json::Value, String> {
        self.run_install_entry_operation(false, stable_id, true)
    }

    pub fn run_forced_msi_uninstaller(
        &mut self,
        stable_id: &str,
    ) -> Result<serde_json::Value, String> {
        self.run_install_entry_operation(true, stable_id, false)
    }

    fn run_install_entry_operation(
        &mut self,
        forced_msi: bool,
        stable_id: &str,
        prefer_quiet: bool,
    ) -> Result<serde_json::Value, String> {
        if !self.plan.targets.iter().any(|target| {
            matches!(
                target,
                CleanupTarget::InstallEntry {
                    stable_id: approved_stable_id,
                    ..
                }
                    if approved_stable_id == stable_id
            )
        }) {
            return Err(
                "vendor uninstall plan does not contain the requested install entry target".into(),
            );
        }
        let operation = if forced_msi {
            PrivilegedOperation::RunForcedMsiUninstaller {
                operation_id: self.plan.id.clone(),
                stable_id: stable_id.into(),
            }
        } else {
            PrivilegedOperation::RunVendorUninstaller {
                operation_id: self.plan.id.clone(),
                stable_id: stable_id.into(),
                prefer_quiet,
            }
        };
        let request = PrivilegedRequest {
            plan: self.plan.clone(),
            approval: self.approval.clone(),
            operation,
            executing_user_sid: self.plan.requested_by_sid.clone(),
            now_epoch_seconds: self.now_epoch_seconds,
        };
        let response = self
            .session
            .send_request(&request)
            .map_err(|error| error.to_string())?;
        if response.get("status").and_then(serde_json::Value::as_str) == Some("completed") {
            Ok(response)
        } else {
            Err(format!("vendor uninstall failed: {response}"))
        }
    }
}

fn json_contains_reboot_required(value: &serde_json::Value) -> bool {
    match value {
        serde_json::Value::Object(map) => {
            map.get("outcome").and_then(serde_json::Value::as_str) == Some("reboot_required")
                || map.values().any(json_contains_reboot_required)
        }
        serde_json::Value::Array(items) => items.iter().any(json_contains_reboot_required),
        _ => false,
    }
}

fn unknown_vendor_uninstall_failure(
    exit_code: Option<i64>,
    reason: &str,
    installer_error: Option<String>,
    installer_recovery: Option<String>,
) -> serde_json::Value {
    let exit_text = exit_code
        .map(|code| format!("with exit code {code}"))
        .unwrap_or_else(|| "without an exit code".into());
    serde_json::json!({
        "message": format!("vendor uninstaller outcome is unknown {exit_text}: {reason}; manual review is required before retrying removal or cleanup"),
        "exit_code": exit_code,
        "outcome": "unknown",
        "windows_installer_error": installer_error,
        "windows_installer_recovery": installer_recovery,
    })
}

fn observed_vendor_uninstall_failure(result: &serde_json::Value) -> Option<serde_json::Value> {
    let Some(uninstallers) = result
        .get("result")
        .and_then(|result| result.get("vendor_uninstallers"))
        .and_then(serde_json::Value::as_array)
    else {
        return Some(unknown_vendor_uninstall_failure(
            None,
            "structured execution evidence is missing",
            None,
            None,
        ));
    };
    if uninstallers.is_empty() {
        return Some(unknown_vendor_uninstall_failure(
            None,
            "structured execution evidence is empty",
            None,
            None,
        ));
    }
    for uninstaller in uninstallers {
        let success = uninstaller
            .get("success")
            .and_then(serde_json::Value::as_bool);
        let outcome_value = uninstaller
            .get("outcome")
            .and_then(serde_json::Value::as_str);
        let outcome = outcome_value.unwrap_or("unknown");
        let exit_code = uninstaller
            .get("exit_code")
            .and_then(serde_json::Value::as_i64);
        let installer_error = uninstaller
            .get("windows_installer_error")
            .and_then(serde_json::Value::as_str)
            .map(str::to_string);
        let installer_recovery = uninstaller
            .get("windows_installer_recovery")
            .and_then(serde_json::Value::as_str)
            .map(str::to_string);
        let worker_detail = uninstaller
            .get("detail")
            .and_then(serde_json::Value::as_str)
            .map(str::to_string);
        if success == Some(false) || matches!(outcome, "failed" | "cancelled") {
            let detail = installer_error
                .as_deref()
                .or(worker_detail.as_deref())
                .unwrap_or(if outcome == "cancelled" {
                    "vendor uninstaller was cancelled"
                } else {
                    "vendor uninstaller failed"
                });
            let action = if outcome == "cancelled" {
                "cancelled"
            } else {
                "failed"
            };
            let exit_text = exit_code
                .map(|code| format!("with exit code {code}"))
                .unwrap_or_else(|| "without an exit code".into());
            return Some(serde_json::json!({
                "message": format!("vendor uninstaller {action} {exit_text}: {detail}"),
                "exit_code": exit_code,
                "outcome": outcome,
                "detail": worker_detail,
                "windows_installer_error": installer_error,
                "windows_installer_recovery": installer_recovery,
            }));
        }
        let recognized_success = matches!(
            outcome_value,
            Some("completed" | "success" | "reboot_required")
        ) && success == Some(true);
        if !recognized_success {
            return Some(unknown_vendor_uninstall_failure(
                exit_code,
                "the worker did not report a recognized success, failure, cancellation, or restart outcome",
                installer_error,
                installer_recovery,
            ));
        }
    }
    None
}

fn prepare_vendor_execution_checkpoint(
    mut result: serde_json::Value,
    forced_msi: bool,
    prefer_quiet: bool,
) -> (serde_json::Value, bool, bool) {
    if let Some(object) = result.as_object_mut() {
        object.insert("forced_msi".into(), serde_json::json!(forced_msi));
        object.insert("prefer_quiet".into(), serde_json::json!(prefer_quiet));
    }
    if let Some(failure) = observed_vendor_uninstall_failure(&result) {
        if let Some(object) = result.as_object_mut() {
            object.insert(
                "error".into(),
                failure
                    .get("message")
                    .cloned()
                    .unwrap_or(serde_json::Value::Null),
            );
            object.insert("observed_failure".into(), failure);
        }
        return (result, true, false);
    }
    let reboot_required = json_contains_reboot_required(&result);
    if reboot_required
        && let Some(object) = result
            .get_mut("result")
            .and_then(serde_json::Value::as_object_mut)
    {
        object.insert(
            "boot_time_epoch_seconds".into(),
            serde_json::json!(wcleaner_windows::approximate_boot_time_epoch_seconds()),
        );
    }
    (result, false, reboot_required)
}

pub trait VendorUninstallExecutor {
    fn run_vendor_uninstaller(&mut self, stable_id: &str) -> Result<serde_json::Value, String>;

    fn run_vendor_uninstaller_preferring_quiet(
        &mut self,
        stable_id: &str,
    ) -> Result<serde_json::Value, String> {
        self.run_vendor_uninstaller(stable_id)
    }

    fn run_forced_msi_uninstaller(&mut self, stable_id: &str) -> Result<serde_json::Value, String> {
        let _ = stable_id;
        Err("forced MSI uninstall execution is not implemented".into())
    }
}

impl VendorUninstallExecutor for ElevatedItemExecutor {
    fn run_vendor_uninstaller(&mut self, stable_id: &str) -> Result<serde_json::Value, String> {
        ElevatedItemExecutor::run_vendor_uninstaller(self, stable_id)
    }

    fn run_vendor_uninstaller_preferring_quiet(
        &mut self,
        stable_id: &str,
    ) -> Result<serde_json::Value, String> {
        ElevatedItemExecutor::run_vendor_uninstaller_preferring_quiet(self, stable_id)
    }

    fn run_forced_msi_uninstaller(&mut self, stable_id: &str) -> Result<serde_json::Value, String> {
        ElevatedItemExecutor::run_forced_msi_uninstaller(self, stable_id)
    }
}

pub trait RestorePointExecutor {
    fn create_restore_point(&mut self) -> Result<serde_json::Value, String>;
}

impl RestorePointExecutor for ElevatedItemExecutor {
    fn create_restore_point(&mut self) -> Result<serde_json::Value, String> {
        ElevatedItemExecutor::create_restore_point(self)
    }
}

pub trait VendorRestorePointExecutor: VendorUninstallExecutor + RestorePointExecutor {}

impl<T> VendorRestorePointExecutor for T where T: VendorUninstallExecutor + RestorePointExecutor {}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum RestorePointFallbackPolicy {
    RequireVerifiedNew,
    AllowUnavailableExplicitly,
    /// The person chose to go without a restore point. None is requested.
    NotRequested,
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct VendorUninstallExecutionOptions {
    pub mode: VendorUninstallMode,
    pub restore_point_fallback: RestorePointFallbackPolicy,
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
struct VendorStageOptions {
    mode: VendorUninstallMode,
    record_operation: bool,
    lock_cleanup: bool,
}

#[derive(Clone, Debug, Eq, PartialEq)]
pub struct RestorePointPreflightOutcome {
    pub protection_created: bool,
    pub boundary_failure: bool,
    pub detail: String,
    pub output: serde_json::Value,
}

fn restore_point_report_value(response: &serde_json::Value) -> Option<&serde_json::Value> {
    response
        .get("result")
        .and_then(|result| result.get("restore_point"))
        .or_else(|| response.get("restore_point"))
}

/// Evaluate the typed worker response without treating an API request as proof
/// of protection. Only a report whose independent enumeration classified the
/// sequence as `verified_new` creates protection. Reused and unverifiable
/// sequences are recoverable preflight failures; malformed or rejected worker
/// responses are boundary failures and must not be papered over by fallback.
pub fn evaluate_restore_point_response(
    response: &serde_json::Value,
) -> RestorePointPreflightOutcome {
    match response.get("status").and_then(serde_json::Value::as_str) {
        Some("completed") => {
            let Some(report_value) = restore_point_report_value(response) else {
                return RestorePointPreflightOutcome {
                    protection_created: false,
                    boundary_failure: true,
                    detail: "worker completed without a restore-point report".into(),
                    output: response.clone(),
                };
            };
            let report = serde_json::from_value::<
                wcleaner_core::restore_point::RestorePointCreationReport,
            >(report_value.clone());
            let Ok(report) = report else {
                return RestorePointPreflightOutcome {
                    protection_created: false,
                    boundary_failure: true,
                    detail: "worker returned a malformed restore-point report".into(),
                    output: response.clone(),
                };
            };
            let status = report.status;
            let expects_new_protection =
                status == wcleaner_core::restore_point::RestorePointRequestStatus::VerifiedNew;
            let booleans_consistent = report.protection_created == expects_new_protection
                && report.verified_enumerated == report.protection_created
                && report.enumeration_attempts > 0;
            let evidence_consistent = match status {
                wcleaner_core::restore_point::RestorePointRequestStatus::VerifiedNew => {
                    report.sequence_existed_before == Some(false)
                        && report.exact_match_after
                        && report.matched_description
                        && report.matched_restore_point_type
                        && report.matched_event_type
                }
                wcleaner_core::restore_point::RestorePointRequestStatus::ReusedExisting => {
                    report.sequence_existed_before == Some(true)
                }
                wcleaner_core::restore_point::RestorePointRequestStatus::RequestedUnverified => {
                    true
                }
            };
            if !booleans_consistent || !evidence_consistent {
                return RestorePointPreflightOutcome {
                    protection_created: false,
                    boundary_failure: true,
                    detail: "worker restore-point report is internally inconsistent".into(),
                    output: report_value.clone(),
                };
            }
            if expects_new_protection {
                RestorePointPreflightOutcome {
                    protection_created: true,
                    boundary_failure: false,
                    detail: format!(
                        "verified new restore point sequence {}",
                        report.sequence_number
                    ),
                    output: report_value.clone(),
                }
            } else {
                let detail = match status {
                    wcleaner_core::restore_point::RestorePointRequestStatus::ReusedExisting => {
                        format!(
                            "Windows reused existing restore point sequence {} instead of creating a new one",
                            report.sequence_number
                        )
                    }
                    wcleaner_core::restore_point::RestorePointRequestStatus::RequestedUnverified => {
                        format!(
                            "restore point sequence {} was requested but could not be verified as a new enumerated restore point",
                            report.sequence_number
                        )
                    }
                    wcleaner_core::restore_point::RestorePointRequestStatus::VerifiedNew => {
                        unreachable!("verified reports are handled above")
                    }
                };
                RestorePointPreflightOutcome {
                    protection_created: false,
                    boundary_failure: false,
                    detail,
                    output: report_value.clone(),
                }
            }
        }
        Some("failed") => {
            let detail = response
                .get("detail")
                .and_then(serde_json::Value::as_str)
                .unwrap_or("restore point creation failed without worker detail");
            RestorePointPreflightOutcome {
                protection_created: false,
                boundary_failure: false,
                detail: detail.into(),
                output: serde_json::json!({
                    "status": "unavailable",
                    "protection_created": false,
                    "verified_enumerated": false,
                    "detail": detail,
                    "worker_response": response,
                }),
            }
        }
        Some("rejected") => {
            let detail = response
                .get("detail")
                .and_then(serde_json::Value::as_str)
                .unwrap_or("worker rejected restore point creation");
            RestorePointPreflightOutcome {
                protection_created: false,
                boundary_failure: true,
                detail: detail.into(),
                output: response.clone(),
            }
        }
        _ => RestorePointPreflightOutcome {
            protection_created: false,
            boundary_failure: true,
            detail: "worker returned an unknown restore-point response status".into(),
            output: response.clone(),
        },
    }
}

fn restore_point_output_with_fallback(
    outcome: &RestorePointPreflightOutcome,
    explicit_fallback: bool,
) -> serde_json::Value {
    let mut output = outcome.output.clone();
    if let Some(object) = output.as_object_mut() {
        object.insert(
            "explicit_fallback".into(),
            serde_json::json!(explicit_fallback),
        );
    }
    output
}

#[derive(Clone, Debug, Eq, PartialEq, Serialize)]
pub struct VendorUninstallWithRestorePointReport {
    pub restore_point: serde_json::Value,
    pub vendor: ExecutionReport,
}

/// Run restore-point preflight and the journaled vendor uninstall stage as one
/// fail-closed workflow. Transport/contract failures are never eligible for
/// fallback. Only an executed preflight that honestly reports disabled,
/// failed, reused, or unverified protection may continue when the interactive
/// caller explicitly supplied the fallback policy.
pub fn execute_vendor_uninstall_with_restore_preflight(
    store: &mut Store,
    plan: &OperationPlan,
    approval: &Approval,
    executor: &mut dyn VendorRestorePointExecutor,
    should_cancel: &mut dyn FnMut() -> bool,
    now_epoch_seconds: u64,
    options: VendorUninstallExecutionOptions,
) -> Result<VendorUninstallWithRestorePointReport, EngineError> {
    execute_vendor_uninstall_with_restore_preflight_pausable(
        store,
        plan,
        approval,
        executor,
        should_cancel,
        &mut || false,
        now_epoch_seconds,
        options,
    )
}

/// Pausable variant: `should_pause` is evaluated before each batch item
/// starts. A pause request never interrupts an in-flight vendor uninstaller —
/// it stops the batch at the next item boundary by transitioning the operation
/// to interrupted-with-pause-reason, leaving every not-yet-started item
/// pending so `resume_vendor_uninstall_operation` continues exactly those.
/// That is the durable-queue pause contract: skip is per-item failure
/// continuation, pause is boundary stop, retry is explicit failed-item reset.
#[allow(clippy::too_many_arguments)]
pub fn execute_vendor_uninstall_with_restore_preflight_pausable(
    store: &mut Store,
    plan: &OperationPlan,
    approval: &Approval,
    executor: &mut dyn VendorRestorePointExecutor,
    should_cancel: &mut dyn FnMut() -> bool,
    should_pause: &mut dyn FnMut() -> bool,
    now_epoch_seconds: u64,
    options: VendorUninstallExecutionOptions,
) -> Result<VendorUninstallWithRestorePointReport, EngineError> {
    let _cleanup_guard = store.lock_cleanup()?;
    approval
        .validate(plan, &plan.requested_by_sid, now_epoch_seconds)
        .map_err(EngineError::Approval)?;
    // The preflight is part of the approved execution attempt. Recording the
    // plan before the external worker call preserves crash/recovery evidence;
    // a refusal below transitions the operation to failed without mutating any
    // install entry.
    store.record_operation(plan, OperationState::Running, now_epoch_seconds)?;
    if options.restore_point_fallback == RestorePointFallbackPolicy::NotRequested {
        // Journaled like an accepted fallback, so a paused batch can resume.
        let restore_point = serde_json::json!({
            "status": "not_requested",
            "protection_created": false,
            "explicit_fallback": true,
        });
        store.record_operation_evidence(
            &plan.id,
            "restore_point_preflight",
            &serde_json::json!({
                "stage": "restore_point_preflight",
                "detail": "no restore point was requested",
                "protection_created": false,
                "boundary_failure": false,
                "explicit_fallback": true,
                "mutation_started": false,
                "report": restore_point,
            }),
            now_epoch_seconds + 1,
        )?;
        return run_vendor_stage_after_preflight(
            store,
            plan,
            approval,
            executor,
            should_cancel,
            should_pause,
            now_epoch_seconds,
            options.mode,
            restore_point,
        );
    }
    let response = match executor.create_restore_point() {
        Ok(response) => response,
        Err(error) => {
            let evidence = serde_json::json!({
                "stage": "restore_point_preflight",
                "protection_created": false,
                "boundary_failure": true,
                "explicit_fallback": false,
                "detail": error,
                "mutation_started": false,
            });
            store.record_operation_evidence(
                &plan.id,
                "restore_point_preflight",
                &evidence,
                now_epoch_seconds + 1,
            )?;
            store.update_operation_state(
                &plan.id,
                OperationState::Failed,
                &evidence,
                now_epoch_seconds + 2,
            )?;
            return Err(EngineError::RestorePointBoundary(
                evidence["detail"]
                    .as_str()
                    .unwrap_or("restore point boundary failed")
                    .into(),
            ));
        }
    };
    let preflight = evaluate_restore_point_response(&response);
    let explicit_fallback = !preflight.protection_created
        && !preflight.boundary_failure
        && options.restore_point_fallback == RestorePointFallbackPolicy::AllowUnavailableExplicitly;
    let restore_point = restore_point_output_with_fallback(&preflight, explicit_fallback);
    let evidence = serde_json::json!({
        "stage": "restore_point_preflight",
        "detail": preflight.detail,
        "protection_created": preflight.protection_created,
        "boundary_failure": preflight.boundary_failure,
        "explicit_fallback": explicit_fallback,
        "mutation_started": false,
        "report": restore_point,
    });
    store.record_operation_evidence(
        &plan.id,
        "restore_point_preflight",
        &evidence,
        now_epoch_seconds + 1,
    )?;
    if preflight.boundary_failure {
        store.update_operation_state(
            &plan.id,
            OperationState::Failed,
            &evidence,
            now_epoch_seconds + 2,
        )?;
        return Err(EngineError::RestorePointBoundary(preflight.detail));
    }
    if !preflight.protection_created
        && options.restore_point_fallback == RestorePointFallbackPolicy::RequireVerifiedNew
    {
        store.update_operation_state(
            &plan.id,
            OperationState::Failed,
            &evidence,
            now_epoch_seconds + 2,
        )?;
        return Err(EngineError::RestorePointUnavailable(preflight.detail));
    }
    run_vendor_stage_after_preflight(
        store,
        plan,
        approval,
        executor,
        should_cancel,
        should_pause,
        now_epoch_seconds,
        options.mode,
        restore_point,
    )
}

#[allow(clippy::too_many_arguments)]
fn run_vendor_stage_after_preflight(
    store: &mut Store,
    plan: &OperationPlan,
    approval: &Approval,
    executor: &mut dyn VendorRestorePointExecutor,
    should_cancel: &mut dyn FnMut() -> bool,
    should_pause: &mut dyn FnMut() -> bool,
    now_epoch_seconds: u64,
    mode: VendorUninstallMode,
    restore_point: serde_json::Value,
) -> Result<VendorUninstallWithRestorePointReport, EngineError> {
    let vendor = execute_vendor_uninstall_stage_with_mode_pausable(
        store,
        plan,
        approval,
        executor,
        should_cancel,
        should_pause,
        now_epoch_seconds,
        VendorStageOptions {
            mode,
            record_operation: false,
            lock_cleanup: false,
        },
    )?;
    Ok(VendorUninstallWithRestorePointReport {
        restore_point,
        vendor,
    })
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum VendorUninstallMode {
    Interactive,
    PreferQuiet,
    ForcedMsi,
}

impl VendorUninstallMode {
    fn forced_msi(self) -> bool {
        self == Self::ForcedMsi
    }

    fn prefer_quiet(self) -> bool {
        self == Self::PreferQuiet
    }
}

pub fn execute_vendor_uninstall_stage(
    store: &mut Store,
    plan: &OperationPlan,
    approval: &Approval,
    executor: &mut dyn VendorUninstallExecutor,
    should_cancel: &mut dyn FnMut() -> bool,
    now_epoch_seconds: u64,
) -> Result<ExecutionReport, EngineError> {
    execute_vendor_uninstall_stage_with_mode(
        store,
        plan,
        approval,
        executor,
        should_cancel,
        now_epoch_seconds,
        VendorStageOptions {
            mode: VendorUninstallMode::Interactive,
            record_operation: true,
            lock_cleanup: true,
        },
    )
}

pub fn execute_vendor_uninstall_stage_preferring_quiet(
    store: &mut Store,
    plan: &OperationPlan,
    approval: &Approval,
    executor: &mut dyn VendorUninstallExecutor,
    should_cancel: &mut dyn FnMut() -> bool,
    now_epoch_seconds: u64,
) -> Result<ExecutionReport, EngineError> {
    execute_vendor_uninstall_stage_with_mode(
        store,
        plan,
        approval,
        executor,
        should_cancel,
        now_epoch_seconds,
        VendorStageOptions {
            mode: VendorUninstallMode::PreferQuiet,
            record_operation: true,
            lock_cleanup: true,
        },
    )
}

pub fn execute_forced_msi_uninstall_stage(
    store: &mut Store,
    plan: &OperationPlan,
    approval: &Approval,
    executor: &mut dyn VendorUninstallExecutor,
    should_cancel: &mut dyn FnMut() -> bool,
    now_epoch_seconds: u64,
) -> Result<ExecutionReport, EngineError> {
    execute_vendor_uninstall_stage_with_mode(
        store,
        plan,
        approval,
        executor,
        should_cancel,
        now_epoch_seconds,
        VendorStageOptions {
            mode: VendorUninstallMode::ForcedMsi,
            record_operation: true,
            lock_cleanup: true,
        },
    )
}

fn execute_vendor_uninstall_stage_with_mode(
    store: &mut Store,
    plan: &OperationPlan,
    approval: &Approval,
    executor: &mut dyn VendorUninstallExecutor,
    should_cancel: &mut dyn FnMut() -> bool,
    now_epoch_seconds: u64,
    stage_options: VendorStageOptions,
) -> Result<ExecutionReport, EngineError> {
    execute_vendor_uninstall_stage_with_mode_pausable(
        store,
        plan,
        approval,
        executor,
        should_cancel,
        &mut || false,
        now_epoch_seconds,
        stage_options,
    )
}

#[allow(clippy::too_many_arguments)]
fn execute_vendor_uninstall_stage_with_mode_pausable(
    store: &mut Store,
    plan: &OperationPlan,
    approval: &Approval,
    executor: &mut dyn VendorUninstallExecutor,
    should_cancel: &mut dyn FnMut() -> bool,
    should_pause: &mut dyn FnMut() -> bool,
    now_epoch_seconds: u64,
    stage_options: VendorStageOptions,
) -> Result<ExecutionReport, EngineError> {
    let _cleanup_guard = if stage_options.lock_cleanup {
        store.lock_cleanup()?
    } else {
        None
    };
    approval
        .validate(plan, &plan.requested_by_sid, now_epoch_seconds)
        .map_err(EngineError::Approval)?;
    if plan.targets.is_empty()
        || !plan
            .targets
            .iter()
            .all(|target| matches!(target, CleanupTarget::InstallEntry { .. }))
    {
        return Err(EngineError::InvalidResumeState(
            "vendor uninstall stage requires only install entry targets".into(),
        ));
    }
    if stage_options.record_operation {
        store.record_operation(plan, OperationState::Running, now_epoch_seconds)?;
    }
    let mut report = ExecutionReport {
        operation_id: plan.id.clone(),
        completed_items: 0,
        failed_items: 0,
        cancelled: false,
        pending_restart: false,
    };
    for target in &plan.targets {
        if should_cancel() {
            store.update_operation_state(
                &plan.id,
                OperationState::Cancelled,
                &serde_json::json!({"reason":"cancelled before vendor uninstall"}),
                now_epoch_seconds + 1,
            )?;
            report.cancelled = true;
            return Ok(report);
        }
        if should_pause() {
            // Pause is a boundary stop, never a mid-item interruption: the
            // in-flight item finished above, and every not-yet-started item
            // stays pending. The operation moves to interrupted so the
            // standard resume path — which validates exactly the pending-only
            // invariant — continues the queue later. This is deliberately
            // indistinguishable-durable from any other interruption: a pause
            // that cannot survive a crash would not be a queue pause at all.
            store.update_operation_state(
                &plan.id,
                OperationState::Interrupted,
                &serde_json::json!({"reason":"paused at batch item boundary by user request"}),
                now_epoch_seconds + 1,
            )?;
            return Ok(report);
        }
        store.record_item_checkpoint(
            &plan.id,
            target,
            OperationItemState::InProgress,
            &serde_json::json!({"stage":"vendor_uninstall","forced_msi":stage_options.mode.forced_msi(),"prefer_quiet":stage_options.mode.prefer_quiet()}),
            now_epoch_seconds + 1,
        )?;
        let CleanupTarget::InstallEntry { stable_id, .. } = target else {
            return Err(EngineError::InvalidResumeState(
                "vendor uninstall target changed shape after validation".into(),
            ));
        };
        let execution = if stage_options.mode.forced_msi() {
            executor.run_forced_msi_uninstaller(stable_id)
        } else if stage_options.mode.prefer_quiet() {
            executor.run_vendor_uninstaller_preferring_quiet(stable_id)
        } else {
            executor.run_vendor_uninstaller(stable_id)
        };
        match execution {
            Ok(result) => {
                let (result, execution_failed, reboot_required) =
                    prepare_vendor_execution_checkpoint(
                        result,
                        stage_options.mode.forced_msi(),
                        stage_options.mode.prefer_quiet(),
                    );
                if execution_failed {
                    store.record_item_checkpoint(
                        &plan.id,
                        target,
                        OperationItemState::Failed,
                        &result,
                        now_epoch_seconds + 2,
                    )?;
                    report.failed_items += 1;
                    continue;
                }
                store.record_item_checkpoint(
                    &plan.id,
                    target,
                    OperationItemState::Completed,
                    &result,
                    now_epoch_seconds + 2,
                )?;
                report.completed_items += 1;
                if reboot_required {
                    store.update_operation_state(
                        &plan.id,
                        OperationState::PendingRestart,
                        &serde_json::json!({"reason":"vendor uninstaller requires reboot"}),
                        now_epoch_seconds + 3,
                    )?;
                    report.pending_restart = true;
                    return Ok(report);
                }
            }
            Err(error) => {
                store.record_item_checkpoint(
                    &plan.id,
                    target,
                    OperationItemState::Failed,
                    &serde_json::json!({"error": error, "stage":"vendor_uninstall", "forced_msi": stage_options.mode.forced_msi(), "prefer_quiet": stage_options.mode.prefer_quiet()}),
                    now_epoch_seconds + 2,
                )?;
                report.failed_items += 1;
            }
        }
    }
    let final_state = if report.failed_items == 0 {
        OperationState::Completed
    } else {
        OperationState::Failed
    };
    store.update_operation_state(
        &plan.id,
        final_state,
        &serde_json::json!({
            "stage":"vendor_uninstall",
            "failed_items": report.failed_items,
            "completed_items": report.completed_items,
        }),
        now_epoch_seconds + 3,
    )?;
    Ok(report)
}

fn privileged_delete_operation_for_target(
    operation_id: &str,
    target: &CleanupTarget,
    store_app_all_users: bool,
) -> Result<PrivilegedOperation, String> {
    match target {
        CleanupTarget::ReviewedLeftover { .. } => {
            Err("reviewed leftovers require checkpointed cleanup".into())
        }
        CleanupTarget::File { path } | CleanupTarget::Directory { path } => {
            Ok(PrivilegedOperation::QuarantineFile {
                operation_id: operation_id.into(),
                path: path.clone(),
            })
        }
        CleanupTarget::JunkFile {
            path,
            size_bytes,
            modified_unix_seconds,
        } => Ok(PrivilegedOperation::DeleteJunkFile {
            operation_id: operation_id.into(),
            path: path.clone(),
            size_bytes: *size_bytes,
            modified_unix_seconds: *modified_unix_seconds,
        }),
        CleanupTarget::RegistryKey { path, view } => Ok(PrivilegedOperation::DeleteRegistryKey {
            operation_id: operation_id.into(),
            key_path: path.clone(),
            view: view.clone(),
        }),
        CleanupTarget::RegistryValue {
            key_path,
            value_name,
            view,
        } => Ok(PrivilegedOperation::DeleteRegistryValue {
            operation_id: operation_id.into(),
            key_path: key_path.clone(),
            value_name: value_name.clone(),
            view: view.clone(),
        }),
        CleanupTarget::StartupEntry {
            startup_id,
            name,
            command,
            source,
            registry_view,
            enabled,
        } => Ok(PrivilegedOperation::SetStartupEntryEnabled {
            operation_id: operation_id.into(),
            startup_id: startup_id.clone(),
            name: name.clone(),
            command: command.clone(),
            source: source.clone(),
            registry_view: registry_view.clone(),
            enabled: *enabled,
        }),
        CleanupTarget::StartupEntryAddition {
            name,
            command,
            source,
            registry_view,
        } => Ok(PrivilegedOperation::AddStartupEntry {
            operation_id: operation_id.into(),
            name: name.clone(),
            command: command.clone(),
            source: source.clone(),
            registry_view: registry_view.clone(),
        }),
        CleanupTarget::StartupEntryRemoval {
            startup_id,
            name,
            command,
            source,
            registry_view,
            expected_enabled,
        } => Ok(PrivilegedOperation::RemoveStartupEntry {
            operation_id: operation_id.into(),
            startup_id: startup_id.clone(),
            name: name.clone(),
            command: command.clone(),
            source: source.clone(),
            registry_view: registry_view.clone(),
            expected_enabled: *expected_enabled,
        }),
        CleanupTarget::InstallListingRename {
            stable_id,
            expected_identity_sha256,
            registry_key,
            view,
            new_display_name,
        } => Ok(PrivilegedOperation::RenameInstallListing {
            operation_id: operation_id.into(),
            stable_id: stable_id.clone(),
            expected_identity_sha256: expected_identity_sha256.clone(),
            registry_key: registry_key.clone(),
            view: view.clone(),
            new_display_name: new_display_name.clone(),
        }),
        CleanupTarget::InstallListingRemoval {
            stable_id,
            expected_identity_sha256,
            registry_key,
            view,
        } => Ok(PrivilegedOperation::RemoveInstallListing {
            operation_id: operation_id.into(),
            stable_id: stable_id.clone(),
            expected_identity_sha256: expected_identity_sha256.clone(),
            registry_key: registry_key.clone(),
            view: view.clone(),
        }),
        CleanupTarget::ScheduledTaskState {
            task_path,
            task_name,
            desired_enabled,
        } => Ok(PrivilegedOperation::SetScheduledTaskEnabled {
            operation_id: operation_id.into(),
            task_path: task_path.clone(),
            task_name: task_name.clone(),
            desired_enabled: *desired_enabled,
        }),
        CleanupTarget::ServiceStartType {
            service_name,
            desired_start_type,
        } => Ok(PrivilegedOperation::SetServiceStartType {
            operation_id: operation_id.into(),
            service_name: service_name.clone(),
            desired_start_type: *desired_start_type,
        }),
        CleanupTarget::StartupFolderEntryAddition {
            name,
            link_path,
            target_path,
            arguments,
        } => Ok(PrivilegedOperation::CreateStartupFolderShortcut {
            operation_id: operation_id.into(),
            name: name.clone(),
            link_path: link_path.clone(),
            target_path: target_path.clone(),
            arguments: arguments.clone(),
        }),
        CleanupTarget::ScheduledTaskAddition {
            task_path,
            task_name,
            action_program,
            action_arguments,
        } => Ok(PrivilegedOperation::CreateScheduledTask {
            operation_id: operation_id.into(),
            task_path: task_path.clone(),
            task_name: task_name.clone(),
            action_program: action_program.clone(),
            action_arguments: action_arguments.clone(),
        }),
        CleanupTarget::ServiceAddition {
            service_name,
            display_name,
            binary_path,
            desired_start_type,
        } => Ok(PrivilegedOperation::CreateService {
            operation_id: operation_id.into(),
            service_name: service_name.clone(),
            display_name: display_name.clone(),
            binary_path: binary_path.clone(),
            desired_start_type: *desired_start_type,
        }),
        CleanupTarget::ScheduledTaskRemoval {
            task_path,
            task_name,
        } => Ok(PrivilegedOperation::RemoveScheduledTask {
            operation_id: operation_id.into(),
            task_path: task_path.clone(),
            task_name: task_name.clone(),
        }),
        CleanupTarget::ServiceRemoval { service_name } => Ok(PrivilegedOperation::RemoveService {
            operation_id: operation_id.into(),
            service_name: service_name.clone(),
        }),
        CleanupTarget::FirefoxExtensionRemoval {
            profile_root,
            extension_id,
            expected_extensions_json_sha256,
            ..
        } => Ok(PrivilegedOperation::RemoveFirefoxExtension {
            operation_id: operation_id.into(),
            profile_root: profile_root.clone(),
            extension_id: extension_id.clone(),
            expected_extensions_json_sha256: expected_extensions_json_sha256.clone(),
        }),
        CleanupTarget::FirefoxExtensionBatchRemoval {
            profile_root,
            extension_ids,
            expected_extensions_json_sha256,
            ..
        } => Ok(PrivilegedOperation::RemoveFirefoxExtensionBatch {
            operation_id: operation_id.into(),
            profile_root: profile_root.clone(),
            extension_ids: extension_ids.clone(),
            expected_extensions_json_sha256: expected_extensions_json_sha256.clone(),
        }),
        CleanupTarget::StartupFolderEntryRemoval {
            startup_id,
            name,
            command,
            source,
            expected_enabled,
        } => Ok(PrivilegedOperation::RemoveStartupFolderEntry {
            operation_id: operation_id.into(),
            startup_id: startup_id.clone(),
            name: name.clone(),
            command: command.clone(),
            source: source.clone(),
            expected_enabled: *expected_enabled,
        }),
        CleanupTarget::BrowserProfileCategoryCleanup {
            browser,
            profile_id,
            profile_root,
            category,
            expected_paths,
        } => Ok(PrivilegedOperation::CleanBrowserProfileCategory {
            operation_id: operation_id.into(),
            browser: browser.clone(),
            profile_id: profile_id.clone(),
            profile_root: profile_root.clone(),
            category: category.clone(),
            expected_paths: expected_paths.clone(),
        }),
        CleanupTarget::StoreAppPackage {
            package_full_name,
            expected_identity_sha256,
        } => Ok(PrivilegedOperation::RemoveStoreAppPackage {
            operation_id: operation_id.into(),
            package_full_name: package_full_name.clone(),
            expected_identity_sha256: expected_identity_sha256.clone(),
            all_users: store_app_all_users,
        }),
        CleanupTarget::StoreAppPackageSkipped { .. } => {
            Err("skipped packages cannot be executed".into())
        }
        CleanupTarget::StoreAppPackageReset {
            package_full_name,
            expected_identity_sha256,
        } => Ok(PrivilegedOperation::ResetStoreAppPackage {
            operation_id: operation_id.into(),
            package_full_name: package_full_name.clone(),
            expected_identity_sha256: expected_identity_sha256.clone(),
        }),
        CleanupTarget::SecureErasure {
            path,
            passes,
            allow_user_data,
            expected_fingerprint,
        } => Ok(PrivilegedOperation::SecurelyDeletePath {
            operation_id: operation_id.into(),
            path: path.clone(),
            passes: *passes,
            allow_user_data: *allow_user_data,
            expected_fingerprint: expected_fingerprint.clone(),
        }),
        CleanupTarget::FreeSpaceWipe {
            drive,
            passes,
            max_fill_bytes,
            min_free_bytes,
            allow_removable,
        } => Ok(PrivilegedOperation::WipeFreeSpace {
            operation_id: operation_id.into(),
            drive: drive.clone(),
            passes: *passes,
            max_fill_bytes: *max_fill_bytes,
            min_free_bytes: *min_free_bytes,
            allow_removable: *allow_removable,
        }),
        CleanupTarget::ProcessTermination {
            process_id,
            executable_path,
            creation_filetime,
        } => Ok(PrivilegedOperation::TerminateProcess {
            operation_id: operation_id.into(),
            process_id: *process_id,
            expected_executable_path: executable_path.clone(),
            expected_creation_filetime: *creation_filetime,
        }),
        CleanupTarget::WindowsToolLaunch { .. } => {
            Err("Windows tool launches require the typed launcher orchestration".into())
        }
        CleanupTarget::MonitoredInstallerCapture { .. } => {
            Err("monitored installer capture requires the typed capture operation".into())
        }
        CleanupTarget::InstallEntry { .. } => {
            Err("install entries require typed vendor uninstall orchestration".into())
        }
    }
}

impl ItemExecutor for ElevatedItemExecutor {
    fn execute(&mut self, target: &CleanupTarget) -> Result<serde_json::Value, String> {
        let operation = privileged_delete_operation_for_target(
            &self.plan.id,
            target,
            matches!(self.plan.account_scope, AccountScope::AllUsers),
        )?;
        let request = PrivilegedRequest {
            plan: self.plan.clone(),
            approval: self.approval.clone(),
            operation,
            executing_user_sid: self.plan.requested_by_sid.clone(),
            now_epoch_seconds: self.now_epoch_seconds,
        };
        let response = self
            .session
            .send_request(&request)
            .map_err(|error| error.to_string())?;
        if response.get("status").and_then(serde_json::Value::as_str) == Some("completed") {
            Ok(response)
        } else {
            // Carry the worker's structured, non-mutating refusal intact.
            // run_plan_items validates it against the exact dispatched item.
            if response.get("junk_preflight").is_some() {
                return Err(response.to_string());
            }
            let worker_error = response
                .get("error")
                .or_else(|| response.get("detail"))
                .and_then(serde_json::Value::as_str)
                .unwrap_or("unknown elevated worker failure");
            if let Some(store_app_error) =
                wcleaner_windows::parse_store_app_operation_error(worker_error)
            {
                return Err(serde_json::json!({
                    "kind": "store_app_worker_failure",
                    "message": format!("elevated worker failed approved item: {}", store_app_error.get("message").and_then(serde_json::Value::as_str).unwrap_or("store app operation failed")),
                    "store_app_error": store_app_error,
                })
                .to_string());
            }
            Err(format!("elevated worker failed approved item: {response}"))
        }
    }
}

fn executor_error_value(target: &CleanupTarget, error: &str) -> serde_json::Value {
    if matches!(
        target,
        CleanupTarget::StoreAppPackage { .. } | CleanupTarget::StoreAppPackageReset { .. }
    ) && let Some(structured) = wcleaner_windows::parse_store_app_operation_error(error)
    {
        return structured;
    }
    serde_json::Value::String(error.to_string())
}

pub trait ItemExecutor {
    fn execute(&mut self, target: &CleanupTarget) -> Result<serde_json::Value, String>;
}

pub fn execute_plan(
    store: &mut Store,
    plan: &OperationPlan,
    approval: &Approval,
    executor: &mut dyn ItemExecutor,
    should_cancel: &mut dyn FnMut() -> bool,
    now_epoch_seconds: u64,
) -> Result<ExecutionReport, EngineError> {
    let _cleanup_guard = store.lock_cleanup()?;
    approval
        .validate(plan, &plan.requested_by_sid, now_epoch_seconds)
        .map_err(EngineError::Approval)?;
    store.record_operation(plan, OperationState::Running, now_epoch_seconds)?;

    run_plan_items(store, plan, executor, should_cancel, now_epoch_seconds, &[])
}

fn is_irreversible_erasure_target(target: &CleanupTarget) -> bool {
    matches!(
        target,
        CleanupTarget::SecureErasure { .. }
            | CleanupTarget::FreeSpaceWipe { .. }
            | CleanupTarget::JunkFile { .. }
    )
}

fn result_reports_cancellation(result: &serde_json::Value) -> bool {
    result.get("cancelled").and_then(serde_json::Value::as_bool) == Some(true)
        || result
            .get("result")
            .and_then(|nested| nested.get("cancelled"))
            .and_then(serde_json::Value::as_bool)
            == Some(true)
}

fn is_app_removal_batch(plan: &OperationPlan) -> bool {
    plan.module == wcleaner_core::Module::WindowsApps
        && plan.targets.len() > 1
        && plan.targets.iter().all(|target| {
            matches!(
                target,
                CleanupTarget::StoreAppPackage { .. }
                    | CleanupTarget::StoreAppPackageSkipped { .. }
            )
        })
}

fn can_continue_app_removal(error: &serde_json::Value) -> bool {
    let failure = &error["store_app_error"];
    if failure["kind"] != "store_app_deployment_failure" {
        return false;
    }
    match failure["details"]["stage"].as_str() {
        Some("deployment_start" | "deployment_result") => true,
        // A failed join can also mean that Windows could not report the result.
        Some("deployment_async_completion") => {
            failure["deployment"]["final_async_status"] == "error"
        }
        _ => false,
    }
}

fn run_plan_items(
    store: &mut Store,
    plan: &OperationPlan,
    executor: &mut dyn ItemExecutor,
    should_cancel: &mut dyn FnMut() -> bool,
    now_epoch_seconds: u64,
    previous: &[wcleaner_storage::OperationItemRecord],
) -> Result<ExecutionReport, EngineError> {
    let app_batch = is_app_removal_batch(plan);
    let junk_batch = plan.module == wcleaner_core::Module::JunkFiles
        && plan.targets.iter().all(|target| {
            matches!(
                target,
                CleanupTarget::File { .. } | CleanupTarget::JunkFile { .. }
            )
        });
    let mut report = ExecutionReport {
        operation_id: plan.id.clone(),
        completed_items: 0,
        failed_items: 0,
        cancelled: false,
        pending_restart: false,
    };

    // On app queue recovery, preserve terminal outcomes even if the process
    // stopped before the aggregate operation state was committed.
    let mut terminal = std::collections::BTreeSet::new();
    let mut skipped_items = 0;
    let mut stopped = false;
    for item in previous {
        match item.state.as_str() {
            "completed" => report.completed_items += 1,
            "failed" => {
                report.failed_items += 1;
                // A crash can separate the failure checkpoint and the operation
                // state update. Reapply the same stop policy before dispatch.
                let payload: serde_json::Value =
                    serde_json::from_str(&item.payload_json).map_err(StorageError::from)?;
                stopped |= !can_continue_app_removal(&payload["error"]);
            }
            "skipped" => skipped_items += 1,
            _ => continue,
        }
        terminal.insert(&item.item_key);
    }
    for target in &plan.targets {
        if stopped {
            break;
        }
        if !terminal.is_empty() && terminal.contains(&wcleaner_storage::operation_item_key(target)?)
        {
            continue;
        }
        if should_cancel() {
            store.update_operation_state(
                &plan.id,
                OperationState::Cancelled,
                &serde_json::json!({"reason":"cancelled before next target"}),
                now_epoch_seconds + 1,
            )?;
            report.cancelled = true;
            return Ok(report);
        }

        if let CleanupTarget::StoreAppPackageSkipped { reason, .. } = target {
            store.record_item_checkpoint(
                &plan.id,
                target,
                OperationItemState::Skipped,
                &serde_json::json!({"reason": reason, "stage": "preflight"}),
                now_epoch_seconds + 1,
            )?;
            skipped_items += 1;
            continue;
        }
        store.record_item_checkpoint(
            &plan.id,
            target,
            OperationItemState::InProgress,
            &serde_json::json!({}),
            now_epoch_seconds + 1,
        )?;
        match executor.execute(target) {
            Ok(result) => {
                if result_reports_cancellation(&result) {
                    store.record_item_checkpoint(
                        &plan.id,
                        target,
                        OperationItemState::Interrupted,
                        &serde_json::json!({"cancellation": result}),
                        now_epoch_seconds + 2,
                    )?;
                    store.update_operation_state(
                        &plan.id,
                        OperationState::Cancelled,
                        &serde_json::json!({"reason":"target reported cancellation"}),
                        now_epoch_seconds + 3,
                    )?;
                    report.cancelled = true;
                    return Ok(report);
                }
                store.record_item_checkpoint(
                    &plan.id,
                    target,
                    OperationItemState::Completed,
                    &result,
                    now_epoch_seconds + 2,
                )?;
                report.completed_items += 1;
            }
            Err(error) => {
                let refusal = if junk_batch {
                    serde_json::from_str::<serde_json::Value>(&error)
                        .ok()
                        .filter(|failure| {
                            wcleaner_core::junk::refusal(&plan.id, target, failure).is_some()
                        })
                } else {
                    None
                };
                let left_in_place = refusal.is_some();
                let error = refusal.unwrap_or_else(|| executor_error_value(target, &error));
                let kind = error["store_app_error"]["kind"].as_str();
                let blocked = app_batch
                    && matches!(
                        kind,
                        Some("store_app_protected_target" | "store_app_dependency_cascade_risk")
                    );
                let mut failure = serde_json::json!({"error": error});
                if left_in_place {
                    // Keep the text-only diagnostic export useful as well.
                    failure["message"] = error["detail"].clone();
                }
                store.record_item_checkpoint(
                    &plan.id,
                    target,
                    if blocked {
                        OperationItemState::Skipped
                    } else {
                        OperationItemState::Failed
                    },
                    &failure,
                    now_epoch_seconds + 2,
                )?;
                if blocked {
                    skipped_items += 1;
                    continue;
                }
                report.failed_items += 1;
                // A refused source was not touched. Count it as a failed item,
                // but don't let it strand other approved files. Never infer
                // continuability from a generic IO/backup/transport error.
                if left_in_place || (app_batch && can_continue_app_removal(&error)) {
                    continue;
                }
                store.update_operation_state(
                    &plan.id,
                    OperationState::Failed,
                    &serde_json::json!({"reason":"target execution failed"}),
                    now_epoch_seconds + 3,
                )?;
                return Ok(report);
            }
        }
    }

    let mut summary = serde_json::json!({"completed_items": report.completed_items});
    if app_batch {
        summary["skipped_items"] = skipped_items.into();
    }
    if app_batch || junk_batch {
        summary["failed_items"] = report.failed_items.into();
    }
    store.update_operation_state(
        &plan.id,
        if report.failed_items == 0 {
            OperationState::Completed
        } else {
            OperationState::Failed
        },
        &summary,
        now_epoch_seconds + 3,
    )?;
    Ok(report)
}

fn restore_point_preflight_permits_vendor_resume(
    store: &Store,
    operation_id: &str,
) -> Result<Option<bool>, EngineError> {
    let Some(payload_json) =
        store.latest_operation_evidence(operation_id, "evidence:restore_point_preflight")?
    else {
        return Ok(None);
    };
    let Ok(payload) = serde_json::from_str::<serde_json::Value>(&payload_json) else {
        return Ok(Some(false));
    };
    let (Some(protection_created), Some(explicit_fallback), Some(boundary_failure)) = (
        payload
            .get("protection_created")
            .and_then(serde_json::Value::as_bool),
        payload
            .get("explicit_fallback")
            .and_then(serde_json::Value::as_bool),
        payload
            .get("boundary_failure")
            .and_then(serde_json::Value::as_bool),
    ) else {
        return Ok(Some(false));
    };
    Ok(Some(
        (protection_created || explicit_fallback) && !boundary_failure,
    ))
}

pub fn resume_vendor_uninstall_operation(
    store: &mut Store,
    operation_id: &str,
    approval: &Approval,
    executor: &mut dyn VendorUninstallExecutor,
    should_cancel: &mut dyn FnMut() -> bool,
    now_epoch_seconds: u64,
) -> Result<ExecutionReport, EngineError> {
    let _cleanup_guard = store.lock_cleanup()?;
    let plan = store
        .operation_plan(operation_id)?
        .ok_or_else(|| EngineError::MissingOperation(operation_id.into()))?;
    let state = store
        .operation_state(operation_id)?
        .unwrap_or_else(|| "missing".into());
    if state != "interrupted" && state != "pending_restart" {
        return Err(EngineError::InvalidResumeState(state));
    }
    if !plan
        .targets
        .iter()
        .all(|target| matches!(target, CleanupTarget::InstallEntry { .. }))
    {
        return Err(EngineError::InvalidResumeState(
            "vendor resume requires only install entry targets".into(),
        ));
    }
    approval
        .validate(&plan, &plan.requested_by_sid, now_epoch_seconds)
        .map_err(EngineError::Approval)?;
    let operation_items = store.all_operation_items(operation_id)?;
    validate_restart_resume_ready_items(&state, &operation_items)?;
    if operation_items
        .iter()
        .any(|item| item.state == "in_progress" || item.state == "failed")
    {
        return Err(EngineError::InvalidResumeState(
            "vendor uninstall outcome is unknown or failed; manual review required".into(),
        ));
    }
    let preflight_permits_resume =
        restore_point_preflight_permits_vendor_resume(store, operation_id)?;
    if preflight_permits_resume == Some(false) {
        return Err(EngineError::InvalidResumeState(
            "restore point preflight did not permit vendor uninstall; start a new operation".into(),
        ));
    }
    if preflight_permits_resume.is_none()
        && operation_items.iter().all(|item| item.state == "pending")
    {
        return Err(EngineError::InvalidResumeState(
            "operation was interrupted before restore point preflight evidence; start a new operation".into(),
        ));
    }
    let mut forced_votes = Vec::new();
    let mut quiet_votes = Vec::new();
    for item in &operation_items {
        let Ok(payload) = serde_json::from_str::<serde_json::Value>(&item.payload_json) else {
            continue;
        };
        if let Some(forced) = payload
            .get("forced_msi")
            .and_then(serde_json::Value::as_bool)
        {
            forced_votes.push(forced);
        }
        if let Some(quiet) = payload
            .get("prefer_quiet")
            .and_then(serde_json::Value::as_bool)
        {
            quiet_votes.push(quiet);
        }
    }
    forced_votes.sort_unstable();
    forced_votes.dedup();
    let forced_msi = match forced_votes.as_slice() {
        [forced] => *forced,
        [] if operation_id.contains("forced-msi") => true,
        [] if operation_id.contains("vendor-uninstall") => false,
        _ => {
            return Err(EngineError::InvalidResumeState(
                "vendor uninstall mode is unknown; manual review required".into(),
            ));
        }
    };
    quiet_votes.sort_unstable();
    quiet_votes.dedup();
    let prefer_quiet = match quiet_votes.as_slice() {
        [quiet] => *quiet,
        [] if operation_id.contains("vendor-quiet-uninstall") => true,
        [] if operation_id.contains("vendor-uninstall") => false,
        [] => false,
        _ => {
            return Err(EngineError::InvalidResumeState(
                "vendor uninstall quiet mode is ambiguous; manual review required".into(),
            ));
        }
    };
    let terminal_keys = operation_items
        .into_iter()
        .filter(|item| item.state == "completed" || item.state == "skipped")
        .map(|item| item.item_key)
        .collect::<std::collections::BTreeSet<_>>();
    store.update_operation_state(
        operation_id,
        OperationState::Running,
        &serde_json::json!({"reason":"approved vendor batch resume"}),
        now_epoch_seconds,
    )?;
    let mut report = ExecutionReport {
        operation_id: operation_id.into(),
        completed_items: 0,
        failed_items: 0,
        cancelled: false,
        pending_restart: false,
    };
    for target in &plan.targets {
        let item_key = wcleaner_storage::operation_item_key(target)?;
        if terminal_keys.contains(&item_key) {
            continue;
        }
        if should_cancel() {
            store.update_operation_state(
                operation_id,
                OperationState::Cancelled,
                &serde_json::json!({"reason":"cancelled before resumed vendor target"}),
                now_epoch_seconds + 1,
            )?;
            report.cancelled = true;
            return Ok(report);
        }
        store.record_item_checkpoint(
            operation_id,
            target,
            OperationItemState::InProgress,
            &serde_json::json!({"resumed": true,"stage":"vendor_uninstall","forced_msi":forced_msi,"prefer_quiet":prefer_quiet}),
            now_epoch_seconds + 1,
        )?;
        let CleanupTarget::InstallEntry { stable_id, .. } = target else {
            return Err(EngineError::InvalidResumeState(
                "vendor uninstall target changed shape after validation".into(),
            ));
        };
        let execution = if forced_msi {
            executor.run_forced_msi_uninstaller(stable_id)
        } else if prefer_quiet {
            executor.run_vendor_uninstaller_preferring_quiet(stable_id)
        } else {
            executor.run_vendor_uninstaller(stable_id)
        };
        match execution {
            Ok(result) => {
                let (result, execution_failed, reboot_required) =
                    prepare_vendor_execution_checkpoint(result, forced_msi, prefer_quiet);
                if execution_failed {
                    store.record_item_checkpoint(
                        operation_id,
                        target,
                        OperationItemState::Failed,
                        &result,
                        now_epoch_seconds + 2,
                    )?;
                    report.failed_items += 1;
                    continue;
                }
                store.record_item_checkpoint(
                    operation_id,
                    target,
                    OperationItemState::Completed,
                    &result,
                    now_epoch_seconds + 2,
                )?;
                report.completed_items += 1;
                if reboot_required {
                    store.update_operation_state(
                        operation_id,
                        OperationState::PendingRestart,
                        &serde_json::json!({"reason":"vendor uninstaller requires reboot"}),
                        now_epoch_seconds + 3,
                    )?;
                    report.pending_restart = true;
                    return Ok(report);
                }
            }
            Err(error) => {
                store.record_item_checkpoint(
                    operation_id,
                    target,
                    OperationItemState::Failed,
                    &serde_json::json!({"error": error, "resumed": true, "forced_msi": forced_msi}),
                    now_epoch_seconds + 2,
                )?;
                report.failed_items += 1;
            }
        }
    }
    let final_state = if report.failed_items == 0 {
        OperationState::Completed
    } else {
        OperationState::Failed
    };
    store.update_operation_state(
        operation_id,
        final_state,
        &serde_json::json!({
            "resumed_vendor_completed_items": report.completed_items,
            "failed_items": report.failed_items,
        }),
        now_epoch_seconds + 3,
    )?;
    Ok(report)
}

fn operation_items_contain_reboot_required(
    items: &[wcleaner_storage::OperationItemRecord],
) -> bool {
    items.iter().any(|item| {
        serde_json::from_str::<serde_json::Value>(&item.payload_json)
            .ok()
            .is_some_and(|payload| json_contains_reboot_required(&payload))
    })
}

fn validate_pending_restart_booted(
    items: &[wcleaner_storage::OperationItemRecord],
) -> Result<(), EngineError> {
    let recorded_boot = items.iter().find_map(|item| {
        serde_json::from_str::<serde_json::Value>(&item.payload_json)
            .ok()?
            .get("result")?
            .get("boot_time_epoch_seconds")
            .and_then(serde_json::Value::as_u64)
    });
    let Some(recorded_boot) = recorded_boot else {
        return Err(EngineError::InvalidResumeState(
            "pending restart is missing boot-time evidence".into(),
        ));
    };
    let current_boot = wcleaner_windows::approximate_boot_time_epoch_seconds()
        .ok_or_else(|| EngineError::InvalidResumeState("boot time is unavailable".into()))?;
    if current_boot.abs_diff(recorded_boot) <= 5 {
        return Err(EngineError::InvalidResumeState(
            "vendor uninstaller requires a system restart before cleanup resumes".into(),
        ));
    }
    Ok(())
}

fn validate_restart_resume_ready_items(
    state: &str,
    items: &[wcleaner_storage::OperationItemRecord],
) -> Result<(), EngineError> {
    if state == "pending_restart" || operation_items_contain_reboot_required(items) {
        validate_pending_restart_booted(items)?;
    }
    Ok(())
}

pub fn validate_restart_resume_ready(store: &Store, operation_id: &str) -> Result<(), EngineError> {
    let state = store
        .operation_state(operation_id)?
        .ok_or_else(|| EngineError::MissingOperation(operation_id.into()))?;
    let items = store.all_operation_items(operation_id)?;
    validate_restart_resume_ready_items(&state, &items)
}

pub fn resume_interrupted_operation(
    store: &mut Store,
    operation_id: &str,
    approval: &Approval,
    executor: &mut dyn ItemExecutor,
    should_cancel: &mut dyn FnMut() -> bool,
    now_epoch_seconds: u64,
) -> Result<ExecutionReport, EngineError> {
    let _cleanup_guard = store.lock_cleanup()?;
    let plan = store
        .operation_plan(operation_id)?
        .ok_or_else(|| EngineError::MissingOperation(operation_id.into()))?;
    let state = store
        .operation_state(operation_id)?
        .unwrap_or_else(|| "missing".into());
    if state != "interrupted" && state != "pending_restart" {
        return Err(EngineError::InvalidResumeState(state));
    }
    if plan.targets.iter().any(is_irreversible_erasure_target) {
        return Err(EngineError::InvalidResumeState(
            "permanent deletion cannot be resumed automatically; start a new explicit operation with fresh confirmation"
                .into(),
        ));
    }
    approval
        .validate(&plan, &plan.requested_by_sid, now_epoch_seconds)
        .map_err(EngineError::Approval)?;
    let operation_items = store.all_operation_items(operation_id)?;
    validate_restart_resume_ready_items(&state, &operation_items)?;
    if is_app_removal_batch(&plan) {
        store.update_operation_state(
            operation_id,
            OperationState::Running,
            &serde_json::json!({"reason":"approved restart resume"}),
            now_epoch_seconds,
        )?;
        return run_plan_items(
            store,
            &plan,
            executor,
            should_cancel,
            now_epoch_seconds,
            &operation_items,
        );
    }
    let mut completed_keys = std::collections::BTreeSet::new();
    let mut terminal_keys = std::collections::BTreeSet::new();
    let mut failed_checkpoints = 0usize;
    for item in operation_items {
        match item.state.as_str() {
            "completed" => {
                completed_keys.insert(item.item_key.clone());
                terminal_keys.insert(item.item_key);
            }
            "skipped" => {
                terminal_keys.insert(item.item_key);
            }
            "failed" => {
                failed_checkpoints += 1;
                terminal_keys.insert(item.item_key);
            }
            _ => {}
        }
    }
    let has_unfinished_vendor_target = plan.targets.iter().any(|target| {
        matches!(target, CleanupTarget::InstallEntry { .. })
            && wcleaner_storage::operation_item_key(target)
                .is_ok_and(|key| !completed_keys.contains(&key))
    });
    if has_unfinished_vendor_target {
        return Err(EngineError::InvalidResumeState(
            "vendor uninstall outcome is unknown after interruption; manual review required".into(),
        ));
    }
    let mut report = ExecutionReport {
        operation_id: operation_id.into(),
        completed_items: 0,
        failed_items: 0,
        cancelled: false,
        pending_restart: false,
    };
    if failed_checkpoints > 0 {
        report.failed_items = failed_checkpoints;
        store.update_operation_state(
            operation_id,
            OperationState::Failed,
            &serde_json::json!({
                "reason":"terminal failed checkpoint preserved after interruption",
                "failed_items":failed_checkpoints,
            }),
            now_epoch_seconds,
        )?;
        return Ok(report);
    }
    store.update_operation_state(
        operation_id,
        OperationState::Running,
        &serde_json::json!({"reason":"approved restart resume"}),
        now_epoch_seconds,
    )?;
    for target in &plan.targets {
        let item_key = wcleaner_storage::operation_item_key(target)?;
        if terminal_keys.contains(&item_key) {
            continue;
        }
        if should_cancel() {
            store.update_operation_state(
                operation_id,
                OperationState::Cancelled,
                &serde_json::json!({"reason":"cancelled before resumed target"}),
                now_epoch_seconds + 1,
            )?;
            report.cancelled = true;
            return Ok(report);
        }
        store.record_item_checkpoint(
            operation_id,
            target,
            OperationItemState::InProgress,
            &serde_json::json!({"resumed": true}),
            now_epoch_seconds + 1,
        )?;
        match executor.execute(target) {
            Ok(result) => {
                if result_reports_cancellation(&result) {
                    store.record_item_checkpoint(
                        operation_id,
                        target,
                        OperationItemState::Interrupted,
                        &serde_json::json!({"cancellation": result, "resumed": true}),
                        now_epoch_seconds + 2,
                    )?;
                    store.update_operation_state(
                        operation_id,
                        OperationState::Cancelled,
                        &serde_json::json!({"reason": "target reported cancellation during resume"}),
                        now_epoch_seconds + 3,
                    )?;
                    report.cancelled = true;
                    return Ok(report);
                }
                store.record_item_checkpoint(
                    operation_id,
                    target,
                    OperationItemState::Completed,
                    &result,
                    now_epoch_seconds + 2,
                )?;
                report.completed_items += 1;
            }
            Err(error) => {
                store.record_item_checkpoint(
                    operation_id,
                    target,
                    OperationItemState::Failed,
                    &serde_json::json!({"error": executor_error_value(target, &error), "resumed": true}),
                    now_epoch_seconds + 2,
                )?;
                store.update_operation_state(
                    operation_id,
                    OperationState::Failed,
                    &serde_json::json!({"reason":"resumed target execution failed"}),
                    now_epoch_seconds + 3,
                )?;
                report.failed_items += 1;
                return Ok(report);
            }
        }
    }
    store.update_operation_state(
        operation_id,
        OperationState::Completed,
        &serde_json::json!({"resumed_completed_items": report.completed_items}),
        now_epoch_seconds + 3,
    )?;
    Ok(report)
}

#[derive(Clone, Debug, Eq, PartialEq, Serialize)]
pub struct StartupRecovery {
    pub operation_id: String,
    pub operation_state: String,
    pub interrupted_items: usize,
}

pub fn reconcile_startup(
    store: &mut Store,
    now_epoch_seconds: u64,
) -> Result<Vec<StartupRecovery>, StorageError> {
    let _guard = store.lock_cleanup()?;
    let mut recovered = Vec::new();
    for (operation_id, operation_state) in store.unfinished_operations()? {
        let mut interrupted_items = 0usize;
        for item in store.in_progress_items(&operation_id)? {
            let target: CleanupTarget = serde_json::from_str(&item.target_json)?;
            let mut payload =
                serde_json::json!({"reason":"process restarted while item was in progress"});
            if matches!(target, CleanupTarget::ReviewedLeftover { .. }) {
                payload["backup_id"] = serde_json::json!(wcleaner_backup::reviewed::backup_id(
                    &operation_id,
                    &target
                )?);
            }
            store.record_item_checkpoint(
                &operation_id,
                &target,
                OperationItemState::Interrupted,
                &payload,
                now_epoch_seconds,
            )?;
            interrupted_items += 1;
        }
        if operation_state == "running" {
            store.update_operation_state(
                &operation_id,
                OperationState::Interrupted,
                &serde_json::json!({"reason":"process restart reconciliation"}),
                now_epoch_seconds,
            )?;
        }
        recovered.push(StartupRecovery {
            operation_id,
            operation_state,
            interrupted_items,
        });
    }
    Ok(recovered)
}

#[cfg(test)]
mod tests {
    use super::*;
    use wcleaner_core::{AccountScope, Module, ScanIntensity};

    struct RecordingExecutor {
        executed: Vec<String>,
        fail_on: Option<String>,
    }

    impl ItemExecutor for RecordingExecutor {
        fn execute(&mut self, target: &CleanupTarget) -> Result<serde_json::Value, String> {
            let key = wcleaner_storage::operation_item_key(target).unwrap();
            self.executed.push(key.clone());
            if self.fail_on.as_deref() == Some(key.as_str()) {
                return Err("executor failure".into());
            }
            Ok(serde_json::json!({"executed": true}))
        }
    }

    fn plan(id: &str) -> OperationPlan {
        OperationPlan {
            id: id.into(),
            module: Module::DesktopUninstall,
            account_scope: AccountScope::CurrentUser,
            scan_intensity: Some(ScanIntensity::Safe),
            targets: vec![
                CleanupTarget::File {
                    path: r"C:\Fixture\one.dll".into(),
                },
                CleanupTarget::File {
                    path: r"C:\Fixture\two.dll".into(),
                },
            ],
            requested_by_sid: "S-1-5-user".into(),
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

    #[test]
    fn junk_source_lock_does_not_strand_other_reviewed_files_or_hide_a_failure() {
        struct FirstFails {
            first_error: String,
            calls: usize,
        }
        impl ItemExecutor for FirstFails {
            fn execute(&mut self, _target: &CleanupTarget) -> Result<serde_json::Value, String> {
                self.calls += 1;
                if self.calls == 1 {
                    Err(self.first_error.clone())
                } else {
                    Ok(serde_json::json!({"executed": true}))
                }
            }
        }
        let mut plan = plan("op-junk-mixed");
        plan.targets = (0..20)
            .map(|i| CleanupTarget::File {
                path: format!(r"C:\Fixture\{i}.tmp"),
            })
            .collect();
        let lock = |index| {
            wcleaner_core::junk::refuse(
                &PrivilegedOperation::QuarantineFile {
                    operation_id: plan.id.clone(),
                    path: format!(r"C:\Fixture\{index}.tmp"),
                },
                wcleaner_core::junk::Refusal::InUse,
            )
            .unwrap()
            .to_string()
        };
        for (module, first_error, expected) in [
            (Module::JunkFiles, lock(0), 19),
            (Module::JunkFiles, lock(1), 0),
            (Module::DesktopUninstall, lock(0), 0),
            (Module::JunkFiles, "vault IO failed (os error 32)".into(), 0),
            (Module::JunkFiles, "access denied (os error 5)".into(), 0),
            (Module::JunkFiles, "worker disconnected".into(), 0),
        ] {
            plan.module = module;
            let mut store = Store::in_memory().unwrap();
            let mut executor = FirstFails {
                first_error,
                calls: 0,
            };
            let result = execute_plan(
                &mut store,
                &plan,
                &approval(&plan),
                &mut executor,
                &mut || false,
                2,
            )
            .unwrap();
            assert_eq!(result.failed_items, 1);
            assert_eq!(result.completed_items, expected);
            assert_eq!(executor.calls, expected + 1);
            assert_eq!(
                store.operation_state(&plan.id).unwrap().as_deref(),
                Some("failed")
            );
            let items = store.all_operation_items(&plan.id).unwrap();
            assert_eq!(items.len(), plan.targets.len());
            let count = |state: &str| items.iter().filter(|item| item.state == state).count();
            assert_eq!(count("completed"), expected);
            assert_eq!(count("failed"), 1);
            assert_eq!(count("pending"), plan.targets.len() - expected - 1);
            let failed = items.iter().find(|item| item.state == "failed").unwrap();
            assert_eq!(
                failed.item_key,
                wcleaner_storage::operation_item_key(&plan.targets[0]).unwrap()
            );
            if expected > 0 {
                let payload: serde_json::Value =
                    serde_json::from_str(&failed.payload_json).unwrap();
                assert_eq!(
                    wcleaner_core::junk::refusal(&plan.id, &plan.targets[0], &payload["error"]),
                    Some(wcleaner_core::junk::Refusal::InUse)
                );
            }
        }
    }

    struct RecordingVendorExecutor {
        calls: usize,
        stable_ids: Vec<String>,
        fail: bool,
        fail_on: Option<String>,
        reboot_required: bool,
    }

    impl VendorUninstallExecutor for RecordingVendorExecutor {
        fn run_vendor_uninstaller(&mut self, stable_id: &str) -> Result<serde_json::Value, String> {
            self.stable_ids.push(stable_id.into());
            self.calls += 1;
            if self.fail || self.fail_on.as_deref() == Some(stable_id) {
                Err("vendor failed".into())
            } else if self.reboot_required {
                Ok(
                    serde_json::json!({"result":{"vendor_uninstallers":[{"outcome":"reboot_required","success":true}]}}),
                )
            } else {
                Ok(
                    serde_json::json!({"result":{"vendor_uninstallers":[{"outcome":"completed","success":true}]}}),
                )
            }
        }

        fn run_vendor_uninstaller_preferring_quiet(
            &mut self,
            stable_id: &str,
        ) -> Result<serde_json::Value, String> {
            self.stable_ids.push(format!("quiet:{stable_id}"));
            self.calls += 1;
            if self.fail || self.fail_on.as_deref() == Some(stable_id) {
                Err("vendor failed".into())
            } else if self.reboot_required {
                Ok(
                    serde_json::json!({"result":{"vendor_uninstallers":[{"outcome":"reboot_required","success":true}]}}),
                )
            } else {
                Ok(
                    serde_json::json!({"result":{"vendor_uninstallers":[{"outcome":"completed","success":true}]}}),
                )
            }
        }
    }

    fn vendor_plan(id: &str) -> OperationPlan {
        OperationPlan {
            id: id.into(),
            module: Module::DesktopUninstall,
            account_scope: AccountScope::CurrentUser,
            scan_intensity: Some(ScanIntensity::Safe),
            targets: vec![CleanupTarget::InstallEntry {
                stable_id: "stable-fixture".into(),
                expected_identity_sha256: "identity".into(),
                approved_unsigned_sha256: None,
            }],
            requested_by_sid: "S-1-5-user".into(),
            created_epoch_seconds: 1,
        }
    }

    #[test]
    fn vendored_success_without_removal_is_journaled_as_failed() {
        struct UnremovedExecutor;
        impl VendorUninstallExecutor for UnremovedExecutor {
            fn run_vendor_uninstaller(
                &mut self,
                _stable_id: &str,
            ) -> Result<serde_json::Value, String> {
                Ok(serde_json::json!({
                    "result": {
                        "vendor_uninstallers": [{
                            "success": false,
                            "outcome": "failed",
                            "exit_code": 0,
                            "detail": "approved program is still registered; cancellation is not completed"
                        }]
                    }
                }))
            }
        }
        let mut store = Store::in_memory().unwrap();
        let plan = vendor_plan("op-vendor-unremoved");
        let report = execute_vendor_uninstall_stage(
            &mut store,
            &plan,
            &approval(&plan),
            &mut UnremovedExecutor,
            &mut || false,
            2,
        )
        .unwrap();
        assert_eq!(report.completed_items, 0);
        assert_eq!(report.failed_items, 1);
        assert_eq!(
            store.operation_state(&plan.id).unwrap().as_deref(),
            Some("failed")
        );
        let item = store.all_operation_items(&plan.id).unwrap().remove(0);
        assert_eq!(item.state, "failed");
        let payload: serde_json::Value = serde_json::from_str(&item.payload_json).unwrap();
        assert!(
            payload["observed_failure"]["message"]
                .as_str()
                .is_some_and(|message| message.contains("still registered")),
            "{payload}"
        );
    }

    #[test]
    fn vendor_stage_journals_success_before_cleanup() {
        let mut store = Store::in_memory().unwrap();
        let plan = vendor_plan("op-vendor");
        let mut executor = RecordingVendorExecutor {
            calls: 0,
            stable_ids: Vec::new(),
            fail: false,
            fail_on: None,
            reboot_required: false,
        };
        let report = execute_vendor_uninstall_stage(
            &mut store,
            &plan,
            &approval(&plan),
            &mut executor,
            &mut || false,
            2,
        )
        .unwrap();
        assert_eq!(report.completed_items, 1);
        assert_eq!(executor.calls, 1);
        assert_eq!(
            store.operation_state(&plan.id).unwrap().as_deref(),
            Some("completed")
        );
        let items = store.all_operation_items(&plan.id).unwrap();
        assert_eq!(items.len(), 1);
        assert_eq!(items[0].state, "completed");
    }

    #[test]
    fn vendor_stage_scopes_each_execution_to_one_install_entry() {
        let mut store = Store::in_memory().unwrap();
        let mut plan = vendor_plan("op-vendor-multi");
        plan.targets.push(CleanupTarget::InstallEntry {
            stable_id: "second-fixture".into(),
            expected_identity_sha256: "second-identity".into(),
            approved_unsigned_sha256: None,
        });
        let mut executor = RecordingVendorExecutor {
            calls: 0,
            stable_ids: Vec::new(),
            fail: false,
            fail_on: None,
            reboot_required: false,
        };
        let report = execute_vendor_uninstall_stage(
            &mut store,
            &plan,
            &approval(&plan),
            &mut executor,
            &mut || false,
            2,
        )
        .unwrap();
        assert_eq!(report.completed_items, 2);
        assert_eq!(executor.calls, 2);
        assert_eq!(
            executor.stable_ids,
            vec!["stable-fixture".to_string(), "second-fixture".to_string()]
        );
        assert!(
            store
                .all_operation_items(&plan.id)
                .unwrap()
                .iter()
                .all(|item| item.state == "completed")
        );
    }

    #[test]
    fn vendor_batch_continues_after_independent_item_failure() {
        let mut store = Store::in_memory().unwrap();
        let mut plan = vendor_plan("op-vendor-mixed");
        plan.targets.push(CleanupTarget::InstallEntry {
            stable_id: "second-fixture".into(),
            expected_identity_sha256: "second-identity".into(),
            approved_unsigned_sha256: None,
        });
        let mut executor = RecordingVendorExecutor {
            calls: 0,
            stable_ids: Vec::new(),
            fail: false,
            fail_on: Some("stable-fixture".into()),
            reboot_required: false,
        };
        let report = execute_vendor_uninstall_stage(
            &mut store,
            &plan,
            &approval(&plan),
            &mut executor,
            &mut || false,
            2,
        )
        .unwrap();
        assert_eq!(report.failed_items, 1);
        assert_eq!(report.completed_items, 1);
        assert_eq!(executor.calls, 2);
        assert_eq!(
            store.operation_state(&plan.id).unwrap().as_deref(),
            Some("failed")
        );
        let items = store.all_operation_items(&plan.id).unwrap();
        let states = items
            .iter()
            .map(|item| item.state.as_str())
            .collect::<Vec<_>>();
        assert_eq!(states.iter().filter(|state| **state == "failed").count(), 1);
        assert_eq!(
            states.iter().filter(|state| **state == "completed").count(),
            1
        );
    }

    #[test]
    fn vendor_batch_pause_stops_at_item_boundary_and_resume_runs_only_pending() {
        let mut store = Store::in_memory().unwrap();
        let mut plan = vendor_plan("cli-vendor-uninstall-pause-fixture");
        plan.targets.push(CleanupTarget::InstallEntry {
            stable_id: "second-fixture".into(),
            expected_identity_sha256: "second-identity".into(),
            approved_unsigned_sha256: None,
        });
        let mut executor = RecordingVendorExecutor {
            calls: 0,
            stable_ids: Vec::new(),
            fail: false,
            fail_on: None,
            reboot_required: false,
        };
        let mut pause_checks = 0usize;
        let initial = execute_vendor_uninstall_stage_with_mode_pausable(
            &mut store,
            &plan,
            &approval(&plan),
            &mut executor,
            &mut || false,
            &mut || {
                pause_checks += 1;
                pause_checks > 1
            },
            2,
            VendorStageOptions {
                mode: VendorUninstallMode::Interactive,
                record_operation: true,
                lock_cleanup: true,
            },
        )
        .unwrap();
        assert_eq!(initial.completed_items, 1);
        assert_eq!(executor.calls, 1);
        assert_eq!(
            store.operation_state(&plan.id).unwrap().as_deref(),
            Some("interrupted")
        );
        let first_key = wcleaner_storage::operation_item_key(&plan.targets[0]).unwrap();
        let second_key = wcleaner_storage::operation_item_key(&plan.targets[1]).unwrap();
        let items = store.all_operation_items(&plan.id).unwrap();
        assert_eq!(
            items
                .iter()
                .find(|item| item.item_key == first_key)
                .map(|item| item.state.as_str()),
            Some("completed")
        );
        assert_eq!(
            items
                .iter()
                .find(|item| item.item_key == second_key)
                .map(|item| item.state.as_str()),
            Some("pending")
        );

        let resumed = resume_vendor_uninstall_operation(
            &mut store,
            &plan.id,
            &approval(&plan),
            &mut executor,
            &mut || false,
            5,
        )
        .unwrap();
        assert_eq!(resumed.completed_items, 1);
        assert_eq!(executor.calls, 2);
        assert_eq!(
            executor.stable_ids,
            vec!["stable-fixture".to_string(), "second-fixture".to_string()]
        );
        assert_eq!(
            store.operation_state(&plan.id).unwrap().as_deref(),
            Some("completed")
        );
    }

    #[test]
    fn vendor_reboot_outcome_blocks_cleanup_until_restart() {
        let mut store = Store::in_memory().unwrap();
        let plan = vendor_plan("op-vendor-reboot");
        let mut executor = RecordingVendorExecutor {
            calls: 0,
            stable_ids: Vec::new(),
            fail: false,
            fail_on: None,
            reboot_required: true,
        };
        let report = execute_vendor_uninstall_stage(
            &mut store,
            &plan,
            &approval(&plan),
            &mut executor,
            &mut || false,
            2,
        )
        .unwrap();
        assert!(report.pending_restart);
        assert_eq!(report.completed_items, 1);
        assert_eq!(
            store.operation_state(&plan.id).unwrap().as_deref(),
            Some("pending_restart")
        );
        let items = store.all_operation_items(&plan.id).unwrap();
        assert!(items[0].payload_json.contains("boot_time_epoch_seconds"));
        let mut executor = RecordingExecutor {
            executed: vec![],
            fail_on: None,
        };
        let error = resume_interrupted_operation(
            &mut store,
            &plan.id,
            &approval(&plan),
            &mut executor,
            &mut || false,
            8,
        )
        .unwrap_err();
        assert!(matches!(error, EngineError::InvalidResumeState(_)));
        assert!(executor.executed.is_empty());
        assert_eq!(
            store.operation_state(&plan.id).unwrap().as_deref(),
            Some("pending_restart")
        );
    }

    #[test]
    fn vendor_stage_rejects_mixed_cleanup_targets() {
        let mut store = Store::in_memory().unwrap();
        let mut plan = vendor_plan("op-vendor-mixed");
        plan.targets.push(CleanupTarget::File {
            path: r"C:\Fixture\file.txt".into(),
        });
        let mut executor = RecordingVendorExecutor {
            calls: 0,
            stable_ids: Vec::new(),
            fail: false,
            fail_on: None,
            reboot_required: false,
        };
        assert!(matches!(
            execute_vendor_uninstall_stage(
                &mut store,
                &plan,
                &approval(&plan),
                &mut executor,
                &mut || false,
                2,
            ),
            Err(EngineError::InvalidResumeState(_))
        ));
        assert_eq!(executor.calls, 0);
    }

    #[test]
    fn approved_plan_executes_each_item_once_and_completes() {
        let mut store = Store::in_memory().unwrap();
        let plan = plan("op-execute");
        let mut executor = RecordingExecutor {
            executed: vec![],
            fail_on: None,
        };
        let report = execute_plan(
            &mut store,
            &plan,
            &approval(&plan),
            &mut executor,
            &mut || false,
            2,
        )
        .unwrap();
        assert_eq!(report.completed_items, 2);
        assert_eq!(executor.executed.len(), 2);
        assert!(store.unfinished_operations().unwrap().is_empty());
    }

    #[test]
    fn cancellation_before_next_item_is_not_success() {
        let mut store = Store::in_memory().unwrap();
        let plan = plan("op-cancel");
        let mut executor = RecordingExecutor {
            executed: vec![],
            fail_on: None,
        };
        let mut checks = 0;
        let report = execute_plan(
            &mut store,
            &plan,
            &approval(&plan),
            &mut executor,
            &mut || {
                checks += 1;
                checks > 1
            },
            2,
        )
        .unwrap();
        assert!(report.cancelled);
        assert_eq!(report.completed_items, 1);
        assert_eq!(
            store.operation_state("op-cancel").unwrap().as_deref(),
            Some("cancelled")
        );
    }

    #[test]
    fn target_reported_cancellation_is_interrupted_not_completed() {
        struct CancellingExecutor;
        impl ItemExecutor for CancellingExecutor {
            fn execute(&mut self, _target: &CleanupTarget) -> Result<serde_json::Value, String> {
                Ok(
                    serde_json::json!({"status": "completed", "result": {"cancelled": true, "detail": "synthetic stop"}}),
                )
            }
        }

        let mut store = Store::in_memory().unwrap();
        let mut one_target_plan = plan("op-target-cancelled");
        one_target_plan.targets.truncate(1);
        let mut executor = CancellingExecutor;
        let report = execute_plan(
            &mut store,
            &one_target_plan,
            &approval(&one_target_plan),
            &mut executor,
            &mut || false,
            2,
        )
        .unwrap();
        assert!(report.cancelled);
        assert_eq!(report.completed_items, 0);
        assert_eq!(report.failed_items, 0);
        assert_eq!(
            store
                .operation_state("op-target-cancelled")
                .unwrap()
                .as_deref(),
            Some("cancelled")
        );
        let items = store.all_operation_items("op-target-cancelled").unwrap();
        assert_eq!(items.len(), 1);
        assert_eq!(items[0].state, "interrupted");
    }

    #[test]
    fn vendor_batch_reboot_resume_only_runs_unstarted_items() {
        let mut store = Store::in_memory().unwrap();
        let mut plan = vendor_plan("cli-vendor-uninstall-resume-fixture");
        plan.targets.push(CleanupTarget::InstallEntry {
            stable_id: "second-fixture".into(),
            expected_identity_sha256: "second-identity".into(),
            approved_unsigned_sha256: None,
        });
        let mut executor = RecordingVendorExecutor {
            calls: 0,
            stable_ids: Vec::new(),
            fail: false,
            fail_on: None,
            reboot_required: true,
        };
        let initial = execute_vendor_uninstall_stage(
            &mut store,
            &plan,
            &approval(&plan),
            &mut executor,
            &mut || false,
            2,
        )
        .unwrap();
        assert!(initial.pending_restart);
        assert_eq!(executor.stable_ids, vec!["stable-fixture".to_string()]);

        executor.reboot_required = false;
        store
            .record_item_checkpoint(
                &plan.id,
                &plan.targets[0],
                OperationItemState::Completed,
                &serde_json::json!({
                    "forced_msi": false,
                    "result": {"boot_time_epoch_seconds": 0}
                }),
                4,
            )
            .unwrap();
        let resumed = resume_vendor_uninstall_operation(
            &mut store,
            &plan.id,
            &approval(&plan),
            &mut executor,
            &mut || false,
            8,
        )
        .unwrap();
        assert_eq!(resumed.completed_items, 1);
        assert_eq!(resumed.failed_items, 0);
        assert!(!resumed.pending_restart);
        assert_eq!(
            executor.stable_ids,
            vec!["stable-fixture".to_string(), "second-fixture".to_string()]
        );
        assert_eq!(
            store.operation_state(&plan.id).unwrap().as_deref(),
            Some("completed")
        );
    }

    #[test]
    fn vendor_batch_resume_never_reruns_skipped_cancellation_items() {
        let mut store = Store::in_memory().unwrap();
        let mut plan = vendor_plan("cli-vendor-uninstall-cancel-skip-fixture");
        plan.targets.push(CleanupTarget::InstallEntry {
            stable_id: "cancelled-fixture".into(),
            expected_identity_sha256: "cancelled-identity".into(),
            approved_unsigned_sha256: None,
        });
        plan.targets.push(CleanupTarget::InstallEntry {
            stable_id: "unfinished-fixture".into(),
            expected_identity_sha256: "unfinished-identity".into(),
            approved_unsigned_sha256: None,
        });
        store
            .record_operation(&plan, OperationState::Running, 1)
            .unwrap();
        store
            .record_item_checkpoint(
                &plan.id,
                &plan.targets[0],
                OperationItemState::Completed,
                &serde_json::json!({"forced_msi": false, "prefer_quiet": false}),
                2,
            )
            .unwrap();
        store
            .record_item_checkpoint(
                &plan.id,
                &plan.targets[1],
                OperationItemState::Skipped,
                &serde_json::json!({"reason": "user-cancelled vendor uninstall is not retried"}),
                3,
            )
            .unwrap();
        store
            .update_operation_state(
                &plan.id,
                OperationState::Interrupted,
                &serde_json::json!({"reason": "test interruption"}),
                4,
            )
            .unwrap();
        let mut executor = RecordingVendorExecutor {
            calls: 0,
            stable_ids: Vec::new(),
            fail: false,
            fail_on: None,
            reboot_required: false,
        };
        let resumed = resume_vendor_uninstall_operation(
            &mut store,
            &plan.id,
            &approval(&plan),
            &mut executor,
            &mut || false,
            5,
        )
        .unwrap();
        assert_eq!(resumed.completed_items, 1);
        assert_eq!(executor.calls, 1);
        assert_eq!(executor.stable_ids, vec!["unfinished-fixture".to_string()]);
        let items = store.all_operation_items(&plan.id).unwrap();
        let skipped_key = wcleaner_storage::operation_item_key(&plan.targets[1]).unwrap();
        assert_eq!(
            items
                .iter()
                .find(|item| item.item_key == skipped_key)
                .map(|item| item.state.as_str()),
            Some("skipped")
        );
    }

    #[test]
    fn vendor_quiet_mode_survives_reboot_resume() {
        let mut store = Store::in_memory().unwrap();
        let mut plan = vendor_plan("cli-vendor-quiet-uninstall-resume-fixture");
        plan.targets.push(CleanupTarget::InstallEntry {
            stable_id: "second-fixture".into(),
            expected_identity_sha256: "second-identity".into(),
            approved_unsigned_sha256: None,
        });
        let mut executor = RecordingVendorExecutor {
            calls: 0,
            stable_ids: Vec::new(),
            fail: false,
            fail_on: None,
            reboot_required: true,
        };
        let initial = execute_vendor_uninstall_stage_preferring_quiet(
            &mut store,
            &plan,
            &approval(&plan),
            &mut executor,
            &mut || false,
            2,
        )
        .unwrap();
        assert!(initial.pending_restart);
        assert_eq!(
            executor.stable_ids,
            vec!["quiet:stable-fixture".to_string()]
        );

        executor.reboot_required = false;
        store
            .record_item_checkpoint(
                &plan.id,
                &plan.targets[0],
                OperationItemState::Completed,
                &serde_json::json!({
                    "forced_msi": false,
                    "prefer_quiet": true,
                    "result": {"boot_time_epoch_seconds": 0}
                }),
                4,
            )
            .unwrap();
        let resumed = resume_vendor_uninstall_operation(
            &mut store,
            &plan.id,
            &approval(&plan),
            &mut executor,
            &mut || false,
            8,
        )
        .unwrap();
        assert_eq!(resumed.completed_items, 1);
        assert_eq!(
            executor.stable_ids,
            vec![
                "quiet:stable-fixture".to_string(),
                "quiet:second-fixture".to_string()
            ]
        );
    }

    #[test]
    fn failed_item_requires_review_and_is_not_auto_resumed() {
        let mut store = Store::in_memory().unwrap();
        let plan = plan("op-failure");
        let fail_key = wcleaner_storage::operation_item_key(&plan.targets[1]).unwrap();
        let mut executor = RecordingExecutor {
            executed: vec![],
            fail_on: Some(fail_key),
        };
        let report = execute_plan(
            &mut store,
            &plan,
            &approval(&plan),
            &mut executor,
            &mut || false,
            2,
        )
        .unwrap();
        assert_eq!(report.failed_items, 1);
        assert!(store.resumable_items("op-failure").unwrap().is_empty());
    }

    #[test]
    fn startup_reconciliation_interrupts_in_progress_items_once() {
        let mut store = Store::in_memory().unwrap();
        let plan = plan("op-reconcile");
        store
            .record_operation(&plan, OperationState::Running, 2)
            .unwrap();
        store
            .record_item_checkpoint(
                "op-reconcile",
                &plan.targets[0],
                OperationItemState::InProgress,
                &serde_json::json!({}),
                3,
            )
            .unwrap();
        let first = reconcile_startup(&mut store, 4).unwrap();
        assert_eq!(first[0].interrupted_items, 1);
        let second = reconcile_startup(&mut store, 5).unwrap();
        assert_eq!(second[0].interrupted_items, 0);
        assert!(
            store
                .unfinished_operations()
                .unwrap()
                .contains(&("op-reconcile".into(), "interrupted".into()))
        );
    }

    #[test]
    fn resume_skips_completed_items_and_retries_interrupted_items_once() {
        let mut store = Store::in_memory().unwrap();
        let plan = plan("op-resume");
        store
            .record_operation(&plan, OperationState::Running, 2)
            .unwrap();
        store
            .record_item_checkpoint(
                &plan.id,
                &plan.targets[0],
                OperationItemState::Completed,
                &serde_json::json!({"completed_before_crash": true}),
                3,
            )
            .unwrap();
        store
            .record_item_checkpoint(
                &plan.id,
                &plan.targets[1],
                OperationItemState::InProgress,
                &serde_json::json!({}),
                4,
            )
            .unwrap();
        reconcile_startup(&mut store, 5).unwrap();
        let mut executor = RecordingExecutor {
            executed: vec![],
            fail_on: None,
        };
        let report = resume_interrupted_operation(
            &mut store,
            &plan.id,
            &approval(&plan),
            &mut executor,
            &mut || false,
            6,
        )
        .unwrap();
        assert_eq!(report.completed_items, 1);
        assert_eq!(executor.executed.len(), 1);
        assert_eq!(
            executor.executed[0],
            wcleaner_storage::operation_item_key(&plan.targets[1]).unwrap()
        );
        assert_eq!(
            store.operation_state(&plan.id).unwrap().as_deref(),
            Some("completed")
        );
    }

    #[test]
    fn resume_refuses_irreversible_erasure_without_dispatch() {
        let mut store = Store::in_memory().unwrap();
        let mut wipe_plan = plan("op-resume-wipe");
        wipe_plan.targets = vec![CleanupTarget::FreeSpaceWipe {
            drive: r"C:\".into(),
            passes: 1,
            max_fill_bytes: None,
            min_free_bytes: 1024,
            allow_removable: false,
        }];
        store
            .record_operation(&wipe_plan, OperationState::Running, 2)
            .unwrap();
        store
            .record_item_checkpoint(
                &wipe_plan.id,
                &wipe_plan.targets[0],
                OperationItemState::InProgress,
                &serde_json::json!({}),
                3,
            )
            .unwrap();
        reconcile_startup(&mut store, 4).unwrap();
        let mut executor = RecordingExecutor {
            executed: vec![],
            fail_on: None,
        };
        let error = resume_interrupted_operation(
            &mut store,
            &wipe_plan.id,
            &approval(&wipe_plan),
            &mut executor,
            &mut || false,
            5,
        )
        .unwrap_err();
        assert!(matches!(error, EngineError::InvalidResumeState(_)));
        assert!(executor.executed.is_empty());
        assert_eq!(
            store.operation_state(&wipe_plan.id).unwrap().as_deref(),
            Some("interrupted")
        );
    }

    #[test]
    fn resume_treats_nested_cancellation_as_interrupted_not_completed() {
        struct CancelExecutor {
            calls: usize,
        }
        impl ItemExecutor for CancelExecutor {
            fn execute(&mut self, _target: &CleanupTarget) -> Result<serde_json::Value, String> {
                self.calls += 1;
                Ok(serde_json::json!({"result": {"cancelled": true}}))
            }
        }
        let mut store = Store::in_memory().unwrap();
        let plan = plan("op-resume-cancel");
        store
            .record_operation(&plan, OperationState::Running, 2)
            .unwrap();
        store
            .record_item_checkpoint(
                &plan.id,
                &plan.targets[0],
                OperationItemState::InProgress,
                &serde_json::json!({}),
                3,
            )
            .unwrap();
        reconcile_startup(&mut store, 4).unwrap();
        let mut executor = CancelExecutor { calls: 0 };
        let report = resume_interrupted_operation(
            &mut store,
            &plan.id,
            &approval(&plan),
            &mut executor,
            &mut || false,
            5,
        )
        .unwrap();
        assert!(report.cancelled);
        assert_eq!(report.completed_items, 0);
        assert_eq!(executor.calls, 1);
        assert_eq!(
            store.operation_state(&plan.id).unwrap().as_deref(),
            Some("cancelled")
        );
        let items = store.all_operation_items(&plan.id).unwrap();
        let candidate_item = items
            .iter()
            .find(|item| {
                item.item_key == wcleaner_storage::operation_item_key(&plan.targets[0]).unwrap()
            })
            .unwrap();
        assert_eq!(candidate_item.state, "interrupted");
    }

    #[test]
    fn resume_refuses_unknown_vendor_uninstall_outcome_without_mutation() {
        let mut store = Store::in_memory().unwrap();
        let mut vendor_plan = plan("op-vendor-resume");
        vendor_plan.targets = vec![CleanupTarget::InstallEntry {
            stable_id: "fixture-install".into(),
            expected_identity_sha256: "fixture-identity".into(),
            approved_unsigned_sha256: None,
        }];
        store
            .record_operation(&vendor_plan, OperationState::Running, 2)
            .unwrap();
        store
            .record_item_checkpoint(
                &vendor_plan.id,
                &vendor_plan.targets[0],
                OperationItemState::InProgress,
                &serde_json::json!({}),
                3,
            )
            .unwrap();
        reconcile_startup(&mut store, 4).unwrap();
        let mut executor = RecordingExecutor {
            executed: vec![],
            fail_on: None,
        };
        let error = resume_interrupted_operation(
            &mut store,
            &vendor_plan.id,
            &approval(&vendor_plan),
            &mut executor,
            &mut || false,
            5,
        )
        .unwrap_err();
        assert!(matches!(error, EngineError::InvalidResumeState(_)));
        assert!(executor.executed.is_empty());
        assert_eq!(
            store.operation_state(&vendor_plan.id).unwrap().as_deref(),
            Some("interrupted")
        );
    }

    #[cfg(windows)]
    #[test]
    fn junk_execution_removes_automatic_file_and_preserves_negative_controls() {
        let temp = tempfile::tempdir().unwrap();
        let root = temp.path().join("Fixture");
        let excluded = root.join("excluded");
        let wildcard_excluded = root.join("excluded-wildcard");
        std::fs::create_dir_all(&excluded).unwrap();
        std::fs::create_dir_all(&wildcard_excluded).unwrap();
        let automatic = root.join("automatic.tmp");
        let protected = root.join("notes.docx");
        let excluded_file = excluded.join("keep.tmp");
        let wildcard_excluded_file = wildcard_excluded.join("keep-wildcard.tmp");
        std::fs::write(&automatic, vec![1u8; 11]).unwrap();
        std::fs::write(&protected, vec![2u8; 17]).unwrap();
        std::fs::write(&excluded_file, vec![3u8; 13]).unwrap();
        std::fs::write(&wildcard_excluded_file, vec![4u8; 19]).unwrap();

        let exclusion = excluded.to_string_lossy().to_string();
        let wildcard_exclusion = root.join("excluded-wild*").to_string_lossy().to_string();
        let scan = wcleaner_scanner::scan_file_roots(&wcleaner_scanner::FileScanOptions {
            roots: vec![wcleaner_scanner::FileScanRoot::owned_install_path(
                &root,
                "junk engine fixture",
            )],
            intensity: ScanIntensity::Safe,
            custom_exclusions: vec![exclusion.clone(), wildcard_exclusion.clone()],
            max_depth: 8,
            max_entries: 100,
            cancel_after_entries: None,
            cancel_requested: None,
        });
        assert!(scan.issues.is_empty(), "{:?}", scan.issues);
        let preview = wcleaner_junk::build_junk_preview(
            &scan,
            &["*".into()],
            &[exclusion, wildcard_exclusion],
            None,
        );
        assert_eq!(preview.automatic_targets.len(), 1);
        assert_eq!(preview.eligible_reclaimable_bytes, 11);

        let mut store = Store::in_memory().unwrap();
        let plan = OperationPlan {
            id: "op-junk-negative-controls".into(),
            module: Module::JunkFiles,
            account_scope: AccountScope::CurrentUser,
            scan_intensity: Some(ScanIntensity::Safe),
            targets: preview.automatic_targets.clone(),
            requested_by_sid: "S-1-5-user".into(),
            created_epoch_seconds: 1,
        };
        let vault = temp.path().join("vault");
        let mut executor = QuarantineExecutor {
            vault: &vault,
            operation_id: &plan.id,
            now_epoch_seconds: 2,
        };
        let execution = execute_plan(
            &mut store,
            &plan,
            &approval(&plan),
            &mut executor,
            &mut || false,
            2,
        )
        .unwrap();

        assert_eq!(execution.completed_items, 1);
        assert_eq!(execution.failed_items, 0);
        assert!(!automatic.exists());
        assert_eq!(std::fs::read(&excluded_file).unwrap(), vec![3u8; 13]);
        assert_eq!(
            std::fs::read(&wildcard_excluded_file).unwrap(),
            vec![4u8; 19]
        );
        assert_eq!(std::fs::read(&protected).unwrap(), vec![2u8; 17]);
        let items = store.all_operation_items(&plan.id).unwrap();
        assert_eq!(items.len(), 1);
        assert_eq!(items[0].state, "completed");
        let payload: serde_json::Value = serde_json::from_str(&items[0].payload_json).unwrap();
        assert_eq!(payload["result"]["junk_deletion"]["status"], "deleted");
        assert_eq!(payload["result"]["junk_deletion"]["size_bytes"], 11);
        assert!(!vault.exists(), "junk files leave no backup behind");
    }

    #[cfg(windows)]
    #[test]
    fn locked_junk_file_fails_execution_without_false_success_or_mutation() {
        use std::os::windows::ffi::OsStrExt;
        use windows_sys::Win32::Foundation::{CloseHandle, INVALID_HANDLE_VALUE};
        use windows_sys::Win32::Storage::FileSystem::{
            CreateFileW, FILE_ATTRIBUTE_NORMAL, FILE_GENERIC_READ, FILE_GENERIC_WRITE,
            OPEN_EXISTING,
        };

        let temp = tempfile::tempdir().unwrap();
        let root = temp.path().join("Fixture");
        std::fs::create_dir_all(&root).unwrap();
        let locked = root.join("locked.tmp");
        std::fs::write(&locked, b"locked-junk").unwrap();
        let wide = locked
            .as_os_str()
            .encode_wide()
            .chain(std::iter::once(0))
            .collect::<Vec<_>>();
        // SAFETY: `wide` is a null-terminated UTF-16 buffer that outlives the
        // call. Optional pointer parameters are null and no template handle is
        // used. The returned handle is checked before CloseHandle.
        let handle = unsafe {
            CreateFileW(
                wide.as_ptr(),
                FILE_GENERIC_READ | FILE_GENERIC_WRITE,
                0,
                std::ptr::null(),
                OPEN_EXISTING,
                FILE_ATTRIBUTE_NORMAL,
                std::ptr::null_mut(),
            )
        };
        assert_ne!(handle, INVALID_HANDLE_VALUE);

        let scan = wcleaner_scanner::scan_file_roots(&wcleaner_scanner::FileScanOptions {
            roots: vec![wcleaner_scanner::FileScanRoot::owned_install_path(
                &root,
                "locked junk fixture",
            )],
            intensity: ScanIntensity::Safe,
            custom_exclusions: Vec::new(),
            max_depth: 8,
            max_entries: 100,
            cancel_after_entries: None,
            cancel_requested: None,
        });
        let preview = wcleaner_junk::build_junk_preview(&scan, &["*.tmp".into()], &[], None);
        assert_eq!(preview.automatic_targets.len(), 1);

        let mut store = Store::in_memory().unwrap();
        let plan = OperationPlan {
            id: "op-junk-locked".into(),
            module: Module::JunkFiles,
            account_scope: AccountScope::CurrentUser,
            scan_intensity: Some(ScanIntensity::Safe),
            targets: preview.automatic_targets.clone(),
            requested_by_sid: "S-1-5-user".into(),
            created_epoch_seconds: 1,
        };
        let vault = temp.path().join("vault");
        let mut executor = QuarantineExecutor {
            vault: &vault,
            operation_id: &plan.id,
            now_epoch_seconds: 2,
        };
        let execution_result = execute_plan(
            &mut store,
            &plan,
            &approval(&plan),
            &mut executor,
            &mut || false,
            2,
        );
        // SAFETY: `handle` was successfully returned by CreateFileW and is
        // closed exactly once after execution.
        unsafe {
            CloseHandle(handle);
        }
        let execution = execution_result.unwrap();

        assert_eq!(execution.completed_items, 0);
        assert_eq!(execution.failed_items, 1);
        assert!(!execution.cancelled);
        assert_eq!(std::fs::read(&locked).unwrap(), b"locked-junk");
        assert_eq!(
            store.operation_state(&plan.id).unwrap().as_deref(),
            Some("failed")
        );
        let items = store.all_operation_items(&plan.id).unwrap();
        assert_eq!(items.len(), 1);
        assert_eq!(items[0].state, "failed");
    }

    #[test]
    fn quarantine_executor_round_trips_a_disposable_file_fixture() {
        let temp = tempfile::tempdir().unwrap();
        let source = temp.path().join("fixture.txt");
        std::fs::write(&source, "fixture").unwrap();
        let vault = temp.path().join("vault");
        let target = CleanupTarget::File {
            path: source.display().to_string(),
        };
        let mut executor = QuarantineExecutor {
            vault: &vault,
            operation_id: "op-quarantine",
            now_epoch_seconds: 2,
        };
        let result = executor.execute(&target).unwrap();
        assert!(!source.exists());
        let backup_id = result["backup_id"].as_str().unwrap();
        wcleaner_backup::verify_backup(&vault, backup_id).unwrap();
        wcleaner_backup::restore_backup_with_security(
            &vault,
            backup_id,
            None,
            Some(&wcleaner_windows::WindowsSecurityMetadataIo),
        )
        .unwrap();
        assert_eq!(std::fs::read_to_string(&source).unwrap(), "fixture");
    }

    #[test]
    fn quarantine_executor_treats_already_absent_leftovers_as_noop() {
        let temp = tempfile::tempdir().unwrap();
        let source = temp.path().join("missing.txt");
        let target = CleanupTarget::File {
            path: source.display().to_string(),
        };
        let vault = temp.path().join("vault");
        let mut executor = QuarantineExecutor {
            vault: &vault,
            operation_id: "op-missing",
            now_epoch_seconds: 1,
        };
        let result = executor.execute(&target).unwrap();
        assert_eq!(
            result.get("status").and_then(serde_json::Value::as_str),
            Some("already_absent")
        );
    }

    #[test]
    fn privileged_delete_operation_for_target_maps_exact_types() {
        let file = CleanupTarget::File {
            path: r"C:\Fixture\file.txt".into(),
        };
        assert!(matches!(
            privileged_delete_operation_for_target("op", &file, false),
            Ok(PrivilegedOperation::QuarantineFile { .. })
        ));
        let startup_removal = CleanupTarget::StartupEntryRemoval {
            startup_id: "startup".into(),
            name: "Fixture".into(),
            command: r"C:\Fixture\fixture.exe".into(),
            source: r"HKCU\Software\Microsoft\Windows\CurrentVersion\Run".into(),
            registry_view: wcleaner_core::RegistryView::X64,
            expected_enabled: true,
        };
        assert!(matches!(
            privileged_delete_operation_for_target("op", &startup_removal, false),
            Ok(PrivilegedOperation::RemoveStartupEntry { .. })
        ));
        let startup_folder_removal = CleanupTarget::StartupFolderEntryRemoval {
            startup_id: "startup-folder".into(),
            name: "Fixture".into(),
            command: r"C:\Startup\fixture.lnk".into(),
            source: r"startup-folder:C:\Startup".into(),
            expected_enabled: true,
        };
        assert!(matches!(
            privileged_delete_operation_for_target("op", &startup_folder_removal, false),
            Ok(PrivilegedOperation::RemoveStartupFolderEntry { .. })
        ));
        let browser_cleanup = CleanupTarget::BrowserProfileCategoryCleanup {
            browser: "Edge".into(),
            profile_id: "Default".into(),
            profile_root: r"C:\Users\Fixture\Edge".into(),
            category: "cache".into(),
            expected_paths: vec![r"C:\Users\Fixture\Edge\Cache\item".into()],
        };
        assert!(matches!(
            privileged_delete_operation_for_target("op", &browser_cleanup, false),
            Ok(PrivilegedOperation::CleanBrowserProfileCategory { .. })
        ));
        let secure_erasure = CleanupTarget::SecureErasure {
            path: "fixture.bin".into(),
            passes: 1,
            allow_user_data: false,
            expected_fingerprint: "fingerprint".into(),
        };
        assert!(matches!(
            privileged_delete_operation_for_target("op", &secure_erasure, false),
            Ok(PrivilegedOperation::SecurelyDeletePath { .. })
        ));
        let store_app = CleanupTarget::StoreAppPackage {
            package_full_name: "Fixture_1.0.0.0_x64__abc".into(),
            expected_identity_sha256: "identity".into(),
        };
        assert!(matches!(
            privileged_delete_operation_for_target("op", &store_app, false),
            Ok(PrivilegedOperation::RemoveStoreAppPackage { .. })
        ));
        let process_close = CleanupTarget::ProcessTermination {
            process_id: 1234,
            executable_path: r"C:\Tools\fixture.exe".into(),
            creation_filetime: 99,
        };
        assert!(matches!(
            privileged_delete_operation_for_target("op", &process_close, false),
            Ok(PrivilegedOperation::TerminateProcess { .. })
        ));
        let install = CleanupTarget::InstallEntry {
            stable_id: "fixture".into(),
            expected_identity_sha256: "test-identity".into(),
            approved_unsigned_sha256: None,
        };
        assert!(privileged_delete_operation_for_target("op", &install, false).is_err());
    }
}
