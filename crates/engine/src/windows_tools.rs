//! Shared Windows Tools launch orchestration.
//!
//! Unelevated tools launch directly in the caller. Catalog tools marked as
//! requiring elevation are brokered through the authenticated typed helper;
//! the helper receives only a tool id plus typed Check Disk options and
//! re-resolves the executable and baseline arguments from the catalog. Every
//! launch can be journaled as process-start evidence; those records never mean
//! that scan, cleanup, repair, restoration, or a custom tool completed.

use thiserror::Error;
use wcleaner_core::windows_tools::{
    WindowsToolLaunchInvocation, WindowsToolLaunchSpec, WindowsToolOrigin, WindowsToolStatus,
};
use wcleaner_storage::{OperationItemState, OperationState, Store};

#[derive(Debug, Error)]
pub enum WindowsToolLaunchError {
    #[error("Windows tools inventory unavailable: {0}")]
    Inventory(String),
    #[error("unknown Windows tool id")]
    UnknownId,
    #[error("invalid Windows tool launch options: {0}")]
    InvalidOptions(String),
    #[error("Windows tool unavailable: {0}")]
    Unavailable(String),
    #[error("{0}")]
    ConfirmationRequired(String),
    #[error("Windows tool launch preparation failed: {0}")]
    Preparation(String),
    #[error("Windows tool launch history failed before process start: {0}")]
    HistoryBeforeLaunch(String),
    #[error("failed to launch Windows tool process: {0}")]
    ProcessStart(String),
    #[error("elevated worker failed Windows tool launch: {0}")]
    Worker(String),
    #[error(transparent)]
    ElevatedIpc(#[from] wcleaner_windows::ElevatedIpcError),
}

#[derive(Clone, Debug, serde::Serialize)]
pub struct WindowsToolLaunchOutcome {
    pub tool: WindowsToolStatus,
    pub invocation: WindowsToolLaunchInvocation,
    pub process_id: Option<u32>,
    pub elevation_brokered: bool,
    pub launch_result: String,
    pub detail: String,
    pub repair_completed: bool,
    pub repair_result: String,
    pub operation_id: String,
    pub history_recorded: bool,
    pub history_error: Option<String>,
    pub inventory_warning: Option<String>,
    pub note: String,
}

fn repair_result(invocation: &WindowsToolLaunchInvocation) -> String {
    if invocation.repair_capable {
        "not_evaluated_launch_is_not_repair_completion".into()
    } else {
        "not_applicable_no_repair_semantics".into()
    }
}

fn outcome(
    tool: WindowsToolStatus,
    invocation: WindowsToolLaunchInvocation,
    process_id: Option<u32>,
    elevation_brokered: bool,
    detail: String,
) -> WindowsToolLaunchOutcome {
    WindowsToolLaunchOutcome {
        repair_result: repair_result(&invocation),
        tool,
        invocation,
        process_id,
        elevation_brokered,
        launch_result: "process_start_succeeded".into(),
        detail,
        repair_completed: false,
        operation_id: String::new(),
        history_recorded: false,
        history_error: None,
        inventory_warning: None,
        note:
            "process launch only; scan, cleanup, repair, restoration, and completion are separate"
                .into(),
    }
}

fn launch_plan(
    status: &WindowsToolStatus,
    launch_spec: &WindowsToolLaunchSpec,
) -> Result<
    (
        wcleaner_core::OperationPlan,
        wcleaner_core::Approval,
        wcleaner_core::CleanupTarget,
        u64,
    ),
    WindowsToolLaunchError,
> {
    let user_sid = wcleaner_windows::current_user_sid().ok_or_else(|| {
        WindowsToolLaunchError::Preparation("current user SID unavailable".into())
    })?;
    let now_duration = std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .map_err(|error| WindowsToolLaunchError::Preparation(error.to_string()))?;
    let now = now_duration.as_secs();
    let target = wcleaner_core::CleanupTarget::WindowsToolLaunch {
        spec: launch_spec.clone(),
    };
    let account_scope = if status.spec.origin == WindowsToolOrigin::Custom {
        wcleaner_core::AccountScope::CurrentUser
    } else {
        wcleaner_core::AccountScope::Machine
    };
    let plan = wcleaner_core::OperationPlan {
        id: format!(
            "windows-tool-launch-{}",
            wcleaner_core::stable_hex_digest(
                format!(
                    "{}|{}|{}|{}",
                    launch_spec.tool_id,
                    now_duration.as_nanos(),
                    user_sid,
                    std::process::id()
                )
                .as_bytes(),
            )
        ),
        module: wcleaner_core::Module::WindowsTools,
        account_scope: account_scope.clone(),
        scan_intensity: None,
        targets: vec![target.clone()],
        requested_by_sid: user_sid.clone(),
        created_epoch_seconds: now,
    };
    let approval = wcleaner_core::Approval {
        operation_id: plan.id.clone(),
        plan_fingerprint: plan.fingerprint(),
        account_scope,
        granted_by_sid: user_sid,
        expires_epoch_seconds: now + 300,
    };
    Ok((plan, approval, target, now))
}

fn journal_start(
    store: &mut Option<&mut Store>,
    plan: &wcleaner_core::OperationPlan,
    target: &wcleaner_core::CleanupTarget,
    invocation: &WindowsToolLaunchInvocation,
    now_epoch_seconds: u64,
) -> Result<(), WindowsToolLaunchError> {
    let Some(store) = store.as_mut() else {
        return Ok(());
    };
    (**store)
        .record_operation(plan, OperationState::Running, now_epoch_seconds)
        .map_err(|error| WindowsToolLaunchError::HistoryBeforeLaunch(error.to_string()))?;
    if let Err(error) = (**store).record_item_checkpoint(
        &plan.id,
        target,
        OperationItemState::InProgress,
        &serde_json::json!({
            "stage": "windows_tool_process_launch",
            "tool_id": invocation.tool_id,
            "requires_elevation": invocation.requires_elevation,
            "changes_system_state": invocation.changes_system_state,
            "launch_is_completion": invocation.launch_is_completion,
        }),
        now_epoch_seconds + 1,
    ) {
        let _ = (**store).update_operation_state(
            &plan.id,
            OperationState::Failed,
            &serde_json::json!({"reason": "failed to journal Windows tool launch start"}),
            now_epoch_seconds + 2,
        );
        return Err(WindowsToolLaunchError::HistoryBeforeLaunch(
            error.to_string(),
        ));
    }
    Ok(())
}

fn journal_success(
    store: &mut Option<&mut Store>,
    plan: &wcleaner_core::OperationPlan,
    target: &wcleaner_core::CleanupTarget,
    outcome_value: &WindowsToolLaunchOutcome,
    now_epoch_seconds: u64,
) -> Option<String> {
    let store = store.as_mut()?;
    let mut payload = serde_json::to_value(outcome_value)
        .unwrap_or_else(|error| serde_json::json!({"serialization_error": error.to_string()}));
    // History metadata describes this write itself and cannot be truthfully
    // known until after the write. Omit it rather than persisting stale false/null values.
    if let Some(object) = payload.as_object_mut() {
        object.remove("history_recorded");
        object.remove("history_error");
    }
    let item_error = (**store)
        .record_item_checkpoint(
            &plan.id,
            target,
            OperationItemState::Completed,
            &payload,
            now_epoch_seconds + 2,
        )
        .err()
        .map(|error| format!("item checkpoint failed: {error}"));
    let operation_error = (**store)
        .update_operation_state(
            &plan.id,
            OperationState::Completed,
            &serde_json::json!({
                "launch_result": outcome_value.launch_result,
                "process_id": outcome_value.process_id,
                "repair_completed": false,
                "note": outcome_value.note,
            }),
            now_epoch_seconds + 3,
        )
        .err()
        .map(|error| format!("operation completion failed: {error}"));
    match (item_error, operation_error) {
        (Some(item), Some(operation)) => Some(format!("{item}; {operation}")),
        (Some(item), None) => Some(item),
        (None, Some(operation)) => Some(operation),
        (None, None) => None,
    }
}

fn journal_failure(
    store: &mut Option<&mut Store>,
    plan: &wcleaner_core::OperationPlan,
    target: &wcleaner_core::CleanupTarget,
    error: &WindowsToolLaunchError,
    now_epoch_seconds: u64,
) {
    let Some(store) = store.as_mut() else {
        return;
    };
    let cancelled_before_start = matches!(
        error,
        WindowsToolLaunchError::ElevatedIpc(wcleaner_windows::ElevatedIpcError::Launch(
            wcleaner_windows::ElevatedLaunchError::Cancelled
        ))
    );
    let payload = serde_json::json!({
        "error": error.to_string(),
        "launch_result": match error {
            _ if cancelled_before_start => "cancelled_before_process_start",
            WindowsToolLaunchError::ElevatedIpc(_) | WindowsToolLaunchError::Worker(_) => {
                "elevated_helper_failed"
            }
            _ => "process_start_failed",
        },
        "repair_completed": false,
    });
    let _ = (**store).record_item_checkpoint(
        &plan.id,
        target,
        OperationItemState::Failed,
        &payload,
        now_epoch_seconds + 2,
    );
    let operation_state = if cancelled_before_start {
        OperationState::Cancelled
    } else {
        OperationState::Failed
    };
    let _ = (**store).update_operation_state(
        &plan.id,
        operation_state,
        &payload,
        now_epoch_seconds + 3,
    );
}

type ResolvedWindowsToolLaunch = (
    WindowsToolLaunchSpec,
    WindowsToolStatus,
    WindowsToolLaunchInvocation,
    Option<String>,
);

fn resolve_launch(
    launch_spec: &WindowsToolLaunchSpec,
) -> Result<ResolvedWindowsToolLaunch, WindowsToolLaunchError> {
    let launch_spec = wcleaner_core::windows_tools::normalize_windows_tool_launch_spec(launch_spec)
        .map_err(WindowsToolLaunchError::InvalidOptions)?;
    let mut inventory_warning = None;
    let tools = match wcleaner_windows::windows_tools_status() {
        Ok(tools) => tools,
        Err(error) => {
            let builtin_tools = wcleaner_windows::builtin_windows_tools_status();
            if builtin_tools
                .iter()
                .any(|tool| tool.spec.id == launch_spec.tool_id)
            {
                inventory_warning = Some(format!(
                    "custom Windows tools inventory unavailable ({error}); using the fixed built-in catalog"
                ));
                builtin_tools
            } else {
                return Err(WindowsToolLaunchError::Inventory(error));
            }
        }
    };
    let status = tools
        .iter()
        .find(|tool| tool.spec.id == launch_spec.tool_id)
        .cloned()
        .ok_or(WindowsToolLaunchError::UnknownId)?;
    let invocation =
        wcleaner_core::windows_tools::resolve_windows_tool_launch(&status.spec, &launch_spec)
            .map_err(WindowsToolLaunchError::InvalidOptions)?;
    if !status.available {
        return Err(WindowsToolLaunchError::Unavailable(
            status.availability_detail.clone(),
        ));
    }
    Ok((launch_spec, status, invocation, inventory_warning))
}

/// Validate the complete launch plan without opening or creating a history
/// database and without starting a process. `launch_windows_tool` repeats this
/// validation immediately before execution because inventory can change.
fn checked_launch(
    launch_spec: &WindowsToolLaunchSpec,
    state_change_confirmed: bool,
) -> Result<ResolvedWindowsToolLaunch, WindowsToolLaunchError> {
    let resolved = resolve_launch(launch_spec)?;
    let (_, status, invocation, _) = &resolved;
    if invocation.confirmation_required && !state_change_confirmed {
        return Err(WindowsToolLaunchError::ConfirmationRequired(format!(
            "{} can change system state; pass explicit state-change confirmation. {}",
            status.spec.name, status.spec.side_effect
        )));
    }
    if status.spec.origin == WindowsToolOrigin::Custom
        && wcleaner_windows::current_process_is_elevated() != Some(false)
    {
        return Err(WindowsToolLaunchError::Unavailable(
            "Custom tools require a verified unelevated caller".into(),
        ));
    }
    Ok(resolved)
}

pub fn validate_windows_tool_launch(
    launch_spec: &WindowsToolLaunchSpec,
    state_change_confirmed: bool,
) -> Result<WindowsToolStatus, WindowsToolLaunchError> {
    checked_launch(launch_spec, state_change_confirmed).map(|(_, status, _, _)| status)
}

/// Resolve, validate, journal, and launch one catalog or custom Windows tool.
/// State changing invocations require `state_change_confirmed`; confirmation
/// means only permission to start the shown process and never asserts
/// completion. When `store` is present, failure to write the pre-launch journal
/// prevents the process from starting.
pub fn launch_windows_tool(
    launch_spec: &WindowsToolLaunchSpec,
    reviewed: &WindowsToolStatus,
    state_change_confirmed: bool,
    mut store: Option<&mut Store>,
) -> Result<WindowsToolLaunchOutcome, WindowsToolLaunchError> {
    let (launch_spec, status, invocation, inventory_warning) =
        checked_launch(launch_spec, state_change_confirmed)?;
    if &status != reviewed {
        return Err(WindowsToolLaunchError::Unavailable(
            "Tool definition changed since review. Refresh and review it again.".into(),
        ));
    }

    let (plan, approval, target, now_epoch_seconds) = launch_plan(&status, &launch_spec)?;
    journal_start(&mut store, &plan, &target, &invocation, now_epoch_seconds)?;

    let execution = if invocation.requires_elevation {
        launch_windows_tool_brokered(
            status,
            invocation,
            launch_spec,
            &plan,
            &approval,
            now_epoch_seconds,
        )
    } else {
        match wcleaner_windows::spawn_windows_tool_invocation(&invocation) {
            Ok(process) => Ok(outcome(
                status,
                invocation,
                Some(process.process_id),
                false,
                process.detail,
            )),
            Err(error) => Err(WindowsToolLaunchError::ProcessStart(error)),
        }
    };

    let completion_epoch_seconds = std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .map(|duration| duration.as_secs())
        .unwrap_or(now_epoch_seconds)
        .max(now_epoch_seconds);
    match execution {
        Ok(mut outcome) => {
            if let Some(warning) = inventory_warning {
                outcome.detail = format!("{warning}; {}", outcome.detail);
                outcome.inventory_warning = Some(warning);
            }
            outcome.operation_id = plan.id.clone();
            outcome.history_error = journal_success(
                &mut store,
                &plan,
                &target,
                &outcome,
                completion_epoch_seconds,
            );
            outcome.history_recorded = store.is_some() && outcome.history_error.is_none();
            Ok(outcome)
        }
        Err(error) => {
            journal_failure(&mut store, &plan, &target, &error, completion_epoch_seconds);
            Err(error)
        }
    }
}

fn launch_windows_tool_brokered(
    status: WindowsToolStatus,
    invocation: WindowsToolLaunchInvocation,
    launch_spec: WindowsToolLaunchSpec,
    plan: &wcleaner_core::OperationPlan,
    approval: &wcleaner_core::Approval,
    now_epoch_seconds: u64,
) -> Result<WindowsToolLaunchOutcome, WindowsToolLaunchError> {
    let mut executor =
        crate::ElevatedItemExecutor::connect_with_error(plan, approval, now_epoch_seconds)
            .map_err(WindowsToolLaunchError::ElevatedIpc)?;
    let response = executor
        .launch_windows_tool(&launch_spec)
        .map_err(WindowsToolLaunchError::Worker)?;
    let launch = response
        .pointer("/result/windows_tool_launch")
        .and_then(serde_json::Value::as_object)
        .ok_or_else(|| {
            WindowsToolLaunchError::Worker(
                "elevated worker returned malformed Windows tool launch evidence".into(),
            )
        })?;
    if launch.get("tool_id").and_then(serde_json::Value::as_str)
        != Some(invocation.tool_id.as_str())
        || launch
            .get("elevation_brokered")
            .and_then(serde_json::Value::as_bool)
            != Some(true)
        || launch
            .get("repair_completed")
            .and_then(serde_json::Value::as_bool)
            != Some(false)
    {
        return Err(WindowsToolLaunchError::Worker(
            "elevated worker returned incorrect Windows tool launch semantics".into(),
        ));
    }
    let process_id = launch
        .get("process_id")
        .and_then(serde_json::Value::as_u64)
        .and_then(|process_id| u32::try_from(process_id).ok())
        .filter(|process_id| *process_id != 0)
        .ok_or_else(|| {
            WindowsToolLaunchError::Worker(
                "elevated worker omitted the launched Windows tool process id".into(),
            )
        })?;
    let detail = launch
        .get("detail")
        .and_then(serde_json::Value::as_str)
        .unwrap_or("process started through the authenticated elevated helper")
        .to_string();
    Ok(outcome(status, invocation, Some(process_id), true, detail))
}
