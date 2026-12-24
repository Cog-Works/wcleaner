//! A completed item can mean “already absent”. Only count deletions that the
//! worker reported for this exact reviewed file.
use std::collections::BTreeMap;
use wcleaner_core::{CleanupTarget, PrivilegedOperation};
use wcleaner_storage::{OperationItemRecord, operation_item_key};

/// Exactly one result for each approved target, in approval order. Do not
/// infer removal from a completed checkpoint, selected bytes or status text.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(crate) enum Outcome {
    /// Gone for good, with the bytes that no other name keeps.
    Deleted(u64),
    Absent,
    Failed,
    NotCompleted,
}

#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub(crate) struct Receipt {
    pub(crate) outcomes: Vec<Outcome>,
    pub(crate) interrupted: bool,
    pub(crate) warning: Option<String>,
}

#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub(crate) struct Totals {
    pub(crate) deleted: usize,
    pub(crate) absent: usize,
    pub(crate) failed: usize,
    pub(crate) not_completed: usize,
    pub(crate) bytes: u64,
}

impl Receipt {
    pub(crate) fn totals(&self) -> Option<Totals> {
        let mut totals = Totals::default();
        for outcome in &self.outcomes {
            match *outcome {
                Outcome::Deleted(bytes) => {
                    totals.bytes = totals.bytes.checked_add(bytes)?;
                    totals.deleted += 1;
                }
                Outcome::Absent => totals.absent += 1,
                Outcome::Failed => totals.failed += 1,
                Outcome::NotCompleted => totals.not_completed += 1,
            }
        }
        Some(totals)
    }

    pub(crate) fn from_records(
        operation: &str,
        targets: &[CleanupTarget],
        records: &[OperationItemRecord],
    ) -> Option<Self> {
        if operation.is_empty() || targets.is_empty() || records.len() != targets.len() {
            return None;
        }
        let mut items = records
            .iter()
            .map(|record| (record.item_key.as_str(), record))
            .collect::<BTreeMap<_, _>>();
        let mut receipt = Self::default();
        for target in targets {
            let item = items.remove(operation_item_key(target).ok()?.as_str())?;
            if serde_json::from_str::<CleanupTarget>(&item.target_json).ok()? != *target {
                return None;
            }
            let outcome = match item.state.as_str() {
                "completed" => deleted_or_absent(operation, target, item)?,
                "failed" => Outcome::Failed,
                "pending" | "skipped" | "interrupted" | "pending_restart" => Outcome::NotCompleted,
                _ => return None,
            };
            receipt.outcomes.push(outcome);
        }
        if !items.is_empty() {
            return None;
        }
        receipt.totals()?;
        Some(receipt)
    }
}

fn deleted_or_absent(
    operation: &str,
    target: &CleanupTarget,
    item: &OperationItemRecord,
) -> Option<Outcome> {
    let CleanupTarget::JunkFile {
        path,
        size_bytes,
        modified_unix_seconds,
    } = target
    else {
        return None;
    };
    let payload: serde_json::Value = serde_json::from_str(&item.payload_json).ok()?;
    let command =
        serde_json::from_value::<PrivilegedOperation>(payload["operation"].clone()).ok()?;
    let approved = PrivilegedOperation::DeleteJunkFile {
        operation_id: operation.to_owned(),
        path: path.clone(),
        size_bytes: *size_bytes,
        modified_unix_seconds: *modified_unix_seconds,
    };
    let result = &payload["result"]["junk_deletion"];
    if payload["status"] != "completed" || command != approved || result["path"] != **path {
        return None;
    }
    match result["status"].as_str()? {
        "deleted" => {
            // A second hard link keeps the contents, so 0 is a valid answer.
            // Any other size would not be the reviewed file.
            let bytes = result["size_bytes"].as_u64()?;
            (bytes == *size_bytes || bytes == 0).then_some(Outcome::Deleted(bytes))
        }
        "already_absent" => Some(Outcome::Absent),
        _ => None,
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use serde_json::json;

    const SIZE: u64 = 20;

    fn target(path: &str) -> CleanupTarget {
        CleanupTarget::JunkFile {
            path: path.to_owned(),
            size_bytes: SIZE,
            modified_unix_seconds: Some(7),
        }
    }

    fn record(path: &str, result: serde_json::Value) -> (CleanupTarget, OperationItemRecord) {
        let target = target(path);
        let item = OperationItemRecord {
            item_key: operation_item_key(&target).unwrap(),
            state: "completed".into(),
            target_json: serde_json::to_string(&target).unwrap(),
            payload_json: json!({
                "status": "completed",
                "operation": PrivilegedOperation::DeleteJunkFile {
                    operation_id: "op".into(),
                    path: path.into(),
                    size_bytes: SIZE,
                    modified_unix_seconds: Some(7),
                },
                "result": result
            })
            .to_string(),
            updated_epoch_seconds: 42,
        };
        (target, item)
    }

    fn deleted(path: &str, bytes: u64) -> serde_json::Value {
        json!({"junk_deletion": {"status": "deleted", "path": path, "size_bytes": bytes}})
    }

    fn absent(path: &str) -> serde_json::Value {
        json!({"junk_deletion": {"status": "already_absent", "path": path}})
    }

    #[test]
    fn counts_only_verified_deletions_and_not_missing_targets() {
        let (a, first) = record("a.tmp", deleted("a.tmp", SIZE));
        let (b, second) = record("b.tmp", deleted("b.tmp", 0));
        let (c, third) = record("c.tmp", absent("c.tmp"));
        let receipt = Receipt::from_records("op", &[a, b, c], &[third, second, first]).unwrap();
        assert_eq!(
            receipt.outcomes,
            [Outcome::Deleted(SIZE), Outcome::Deleted(0), Outcome::Absent]
        );
        assert_eq!(
            receipt.totals(),
            Some(Totals {
                deleted: 2,
                absent: 1,
                bytes: SIZE,
                ..Totals::default()
            })
        );
    }

    #[test]
    fn unknown_skipped_or_mismatched_results_never_become_success() {
        let (a, mut item) = record("a.tmp", absent("a.tmp"));
        let targets = std::slice::from_ref(&a);
        assert!(Receipt::from_records("op", targets, &[]).is_none());
        assert!(Receipt::from_records("other", targets, &[item.clone()]).is_none());
        assert!(
            Receipt::from_records("op", &[a.clone(), a.clone()], &[item.clone(), item.clone()])
                .is_none()
        );
        item.state = "skipped".into();
        assert_eq!(
            Receipt::from_records("op", targets, &[item])
                .unwrap()
                .outcomes,
            [Outcome::NotCompleted]
        );
        for unsupported in [
            json!({}),
            absent("b.tmp"),
            deleted("b.tmp", SIZE),
            deleted("a.tmp", SIZE + 1),
            json!({"junk_deletion": {"status": "deleted", "path": "a.tmp"}}),
            json!({"junk_deletion": {"status": "moved", "path": "a.tmp"}}),
            json!({"file_backup": {"status": "already_absent", "path": "a.tmp"}}),
        ] {
            let (_, bad) = record("a.tmp", unsupported);
            assert!(Receipt::from_records("op", targets, &[bad]).is_none());
        }
    }

    #[test]
    fn partial_journal_keeps_exact_order_without_inventing_deletions() {
        let (a, first) = record("a.tmp", deleted("a.tmp", SIZE));
        let (b, mut second) = record("b.tmp", json!({}));
        second.state = "failed".into();
        let (c, mut third) = record("c.tmp", json!({}));
        third.state = "pending".into();
        let targets = [a, b, c];
        let receipt = Receipt::from_records("op", &targets, &[third, first, second]).unwrap();
        assert_eq!(
            receipt.outcomes,
            [
                Outcome::Deleted(SIZE),
                Outcome::Failed,
                Outcome::NotCompleted
            ]
        );
        assert_eq!(
            receipt.totals(),
            Some(Totals {
                deleted: 1,
                failed: 1,
                not_completed: 1,
                bytes: SIZE,
                ..Totals::default()
            })
        );
    }

    #[test]
    fn overflow_or_unrecognized_state_fails_closed() {
        let too_many = Receipt {
            outcomes: vec![Outcome::Deleted(u64::MAX), Outcome::Deleted(1)],
            ..Receipt::default()
        };
        assert!(too_many.totals().is_none());
        let (target, mut item) = record("unsafe.tmp", json!({}));
        item.state = "in_progress".into();
        assert!(Receipt::from_records("op", &[target], &[item]).is_none());
    }

    #[test]
    fn journal_digest_order_cannot_switch_the_file_that_was_deleted() {
        use wcleaner_core::{AccountScope, Module, OperationPlan, ScanIntensity};
        use wcleaner_storage::{OperationItemState, OperationState, Store};

        let (gone, evidence) = record("gone.tmp", deleted("gone.tmp", SIZE));
        let busy = target("held.tmp");
        let plan = OperationPlan {
            id: "op".into(),
            module: Module::JunkFiles,
            account_scope: AccountScope::CurrentUser,
            scan_intensity: Some(ScanIntensity::Safe),
            targets: vec![busy.clone(), gone.clone(), target("later.tmp")],
            created_epoch_seconds: 40,
            requested_by_sid: "fixture".into(),
        };
        let mut store = Store::in_memory().unwrap();
        store
            .record_operation(&plan, OperationState::Failed, 40)
            .unwrap();
        store
            .record_item_checkpoint(
                "op",
                &busy,
                OperationItemState::Failed,
                &json!({"error":"source is in use"}),
                41,
            )
            .unwrap();
        store
            .record_item_checkpoint(
                "op",
                &gone,
                OperationItemState::Completed,
                &serde_json::from_str(&evidence.payload_json).unwrap(),
                42,
            )
            .unwrap();
        let ordered_by_digest = store.all_operation_items("op").unwrap();
        let receipt = Receipt::from_records("op", &plan.targets, &ordered_by_digest).unwrap();
        assert_eq!(
            receipt.outcomes,
            [
                Outcome::Failed,
                Outcome::Deleted(SIZE),
                Outcome::NotCompleted
            ]
        );
        let mut mismatched = ordered_by_digest;
        let proof = mismatched
            .iter_mut()
            .find(|item| item.state == "completed")
            .unwrap();
        let mut payload: serde_json::Value = serde_json::from_str(&proof.payload_json).unwrap();
        payload["operation"]["path"] = json!("held.tmp");
        proof.payload_json = payload.to_string();
        assert!(Receipt::from_records("op", &plan.targets, &mismatched).is_none());
    }
}
