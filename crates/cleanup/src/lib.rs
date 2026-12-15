//! Portable execution engine for reviewed leftovers. Only the authenticated
//! adapter performs Windows mutations. Restart never schedules path-only deletes.
use serde::Serialize;
use serde_json::json;
use std::collections::HashMap;
use wcleaner_backup::reviewed::Outcome;
use wcleaner_core::{Approval, CleanupTarget, Module, OperationPlan};
use wcleaner_storage::{
    OperationItemState as Item, OperationState as State, StorageError, Store, operation_item_key,
};

#[derive(Debug, thiserror::Error)]
pub enum Error {
    #[error("cleanup refused: {0}")]
    Invalid(&'static str),
    #[error(
        "worker outcome unknown for {0}. Inspect the vault and review the plan before resuming"
    )]
    Interrupted(String),
    #[error(transparent)]
    Storage(#[from] StorageError),
}

#[derive(Debug, Default, Serialize)]
pub struct Report {
    pub operation_id: String,
    pub completed_items: usize,
    pub skipped_items: usize,
    pub failed_items: usize,
    pub cancelled: bool,
    pub pending_restart: bool,
}

pub struct Execution<'a> {
    pub plan: &'a OperationPlan,
    pub approval: &'a Approval,
    pub user_sid: &'a str,
    pub now: u64,
    pub boot: Option<u64>,
}

impl Execution<'_> {
    pub fn run(
        &self,
        store: &mut Store,
        resume: bool,
        mut cancelled: impl FnMut() -> bool,
        mut execute: impl FnMut(usize) -> Result<Outcome, String>,
    ) -> Result<Report, Error> {
        let plan = self.plan;
        self.approval
            .validate(plan, self.user_sid, self.now)
            .map_err(|_| Error::Invalid("invalid approval"))?;
        if plan.module != Module::DesktopUninstall
            || plan.targets.is_empty()
            || !plan
                .targets
                .iter()
                .all(|t| matches!(t, CleanupTarget::ReviewedLeftover { .. }))
        {
            return Err(Error::Invalid("expected reviewed leftovers"));
        }
        let _guard = store.lock_cleanup()?;
        let mut previous = HashMap::new();
        if resume {
            let journal_len = store.journal_len(&plan.id)?;
            let state = store
                .operation_state(&plan.id)?
                .ok_or(Error::Invalid("unknown operation"))?;
            if !matches!(state.as_str(), "interrupted" | "pending_restart")
                || store.operation_plan(&plan.id)?.as_ref() != Some(plan)
            {
                return Err(Error::Invalid("operation is not resumable"));
            }
            for item in store.all_operation_items(&plan.id)? {
                if item.state == "pending_restart" {
                    let payload: serde_json::Value = serde_json::from_str(&item.payload_json)
                        .map_err(|_| Error::Invalid("missing boot evidence"))?;
                    if payload["approval_expiry"].as_u64()
                        == Some(self.approval.expires_epoch_seconds)
                    {
                        return Err(Error::Invalid("fresh approval required"));
                    }
                    let recorded = payload["boot"]
                        .as_u64()
                        .ok_or(Error::Invalid("missing boot evidence"))?;
                    if self
                        .boot
                        .is_none_or(|boot| boot <= recorded.saturating_add(5))
                    {
                        return Err(Error::Invalid("restart required"));
                    }
                }
                previous.insert(item.item_key, item.state);
            }
            if state == "pending_restart" && !previous.values().any(|s| s == "pending_restart") {
                return Err(Error::Invalid("missing restart checkpoint"));
            }
            for target in &plan.targets {
                let key = operation_item_key(target)?;
                if !matches!(
                    previous.get(&key).map(String::as_str),
                    Some("pending" | "pending_restart" | "completed" | "skipped" | "interrupted")
                ) {
                    return Err(Error::Invalid(
                        "missing or failed checkpoint requires review",
                    ));
                }
            }
            store.transition_operation(
                &plan.id,
                Some((&state, journal_len)),
                State::Running,
                &json!({"resume":true}),
                self.now,
            )?;
        } else {
            store.record_operation(plan, State::Running, self.now)?;
        }
        let mut report = Report {
            operation_id: plan.id.clone(),
            ..Default::default()
        };
        let mut state = State::Completed;
        for (index, target) in plan.targets.iter().enumerate() {
            let key = operation_item_key(target)?;
            let prior = previous.get(&key).map(String::as_str);
            if matches!(prior, Some("completed" | "skipped")) {
                continue;
            }
            if cancelled() {
                report.cancelled = true;
                state = State::Cancelled;
                break;
            }
            // A crash between the external mutation and the terminal checkpoint
            // is ambiguous. Never retry a possibly completed removal.
            let reserved_id = wcleaner_backup::reviewed::backup_id(&plan.id, target)?;
            let result = if prior == Some("interrupted") {
                Ok(Outcome::Skipped {
                    reason: "unknown outcome after interruption; inspect vault".into(),
                })
            } else {
                store.record_item_checkpoint(
                    &plan.id,
                    target,
                    Item::InProgress,
                    &json!({"resume":resume, "backup_id":reserved_id}),
                    self.now,
                )?;
                execute(index)
            };
            let (checkpoint, mut payload) = match result {
                Ok(Outcome::Interrupted) => {
                    let payload =
                        json!({"reason":"worker outcome unknown","backup_id":reserved_id});
                    store.record_item_checkpoint(
                        &plan.id,
                        target,
                        Item::Interrupted,
                        &payload,
                        self.now,
                    )?;
                    store.update_operation_state(
                        &plan.id,
                        State::Interrupted,
                        &payload,
                        self.now,
                    )?;
                    return Err(Error::Interrupted(plan.id.clone()));
                }
                Ok(Outcome::Applied { backup_id }) => {
                    report.completed_items += 1;
                    (Item::Completed, json!({"backup_id":backup_id}))
                }
                Ok(Outcome::Skipped { reason }) => {
                    report.skipped_items += 1;
                    (Item::Skipped, json!({"reason":reason}))
                }
                Ok(Outcome::Locked) if prior != Some("pending_restart") && self.boot.is_some() => {
                    state = State::PendingRestart;
                    report.pending_restart = true;
                    (
                        Item::PendingRestart,
                        json!({"boot":self.boot,"reason":"locked","approval_expiry":self.approval.expires_epoch_seconds}),
                    )
                }
                failure => {
                    let error = failure
                        .err()
                        .unwrap_or_else(|| "locked after retry or boot time unavailable".into());
                    report.failed_items += 1;
                    state = State::Failed;
                    (Item::Failed, json!({"error":error}))
                }
            };
            if prior == Some("interrupted") || checkpoint == Item::PendingRestart {
                payload["backup_id"] = json!(reserved_id);
            }
            store.record_item_checkpoint(&plan.id, target, checkpoint, &payload, self.now)?;
            if state == State::Failed {
                break;
            }
            if cancelled() {
                report.cancelled = true;
                report.pending_restart = false;
                state = State::Cancelled;
                break;
            }
            if state == State::PendingRestart {
                break;
            }
        }
        store.update_operation_state(&plan.id, state, &json!(report), self.now)?;
        Ok(report)
    }
}
