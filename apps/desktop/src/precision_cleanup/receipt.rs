//! A completed item can mean “already absent”. Only count removals with
//! matching recovery evidence. Worker payloads do not measure free space.
use std::collections::BTreeMap;
use wcleaner_core::{CleanupTarget, PrivilegedOperation, stable_hex_digest};
use wcleaner_storage::{OperationItemRecord, operation_item_key};

/// Exactly one result for each approved target, in approval order. Do not
/// infer removal from a completed checkpoint, selected bytes or status text.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(crate) enum Outcome {
    Vault(u64),
    RecycleBin(u64),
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
    pub(crate) moved: usize,
    pub(crate) recycled: usize,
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
                Outcome::Vault(bytes) | Outcome::RecycleBin(bytes) => {
                    totals.bytes = totals.bytes.checked_add(bytes)?;
                    totals.moved += 1;
                    totals.recycled += usize::from(matches!(outcome, Outcome::RecycleBin(_)));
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
            let CleanupTarget::File { path } = target else {
                return None;
            };
            let item = items.remove(operation_item_key(target).ok()?.as_str())?;
            if serde_json::from_str::<CleanupTarget>(&item.target_json).ok()? != *target {
                return None;
            }
            let outcome = match item.state.as_str() {
                "completed" => moved_or_absent(operation, path, item)?,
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

fn moved_or_absent(operation: &str, path: &str, item: &OperationItemRecord) -> Option<Outcome> {
    let payload: serde_json::Value = serde_json::from_str(&item.payload_json).ok()?;
    let command =
        serde_json::from_value::<PrivilegedOperation>(payload["operation"].clone()).ok()?;
    if payload["status"] != "completed"
        || !matches!(
            command, PrivilegedOperation::QuarantineFile { operation_id, path: recorded }
                if operation_id == operation && recorded == path
        )
    {
        return None;
    }
    let result = payload.get("result")?;
    match (result.get("file_backup"), result.get("recycle_bin")) {
        (Some(backup), None) if backup["status"] == "already_absent" => {
            (backup["path"].as_str() == Some(path)).then_some(Outcome::Absent)
        }
        (Some(backup), None) => {
            let manifest: wcleaner_backup::BackupManifest =
                serde_json::from_value(backup.clone()).ok()?;
            let [entry] = manifest.entries.as_slice() else {
                return None;
            };
            if manifest.format_version != 1
                || manifest.operation_id != operation
                || manifest.original_path != path
                || manifest.item_key != item.item_key
                || manifest.original_is_directory
                || manifest.backup_id
                    != stable_hex_digest(format!("{operation}:{}", item.item_key).as_bytes())
                || entry.is_directory
                || entry.relative_path != "content"
                || entry.sha256.as_ref().is_none_or(|digest| {
                    digest.len() != 64 || !digest.bytes().all(|b| b.is_ascii_hexdigit())
                })
            {
                return None;
            }
            Some(Outcome::Vault(entry.size_bytes))
        }
        (None, Some(recycle)) if recycle["disposition"] == "recycle_bin" => {
            let proof: wcleaner_backup::RecycleBinReceipt =
                serde_json::from_value(recycle["receipt"].clone()).ok()?;
            if proof.original_path != path
                || proof.recycled_path.is_empty()
                || proof.info_path.is_empty()
            {
                return None;
            }
            Some(Outcome::RecycleBin(proof.size_bytes))
        }
        _ => None,
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use serde_json::json;

    fn record(path: &str, result: serde_json::Value) -> (CleanupTarget, OperationItemRecord) {
        let target = CleanupTarget::File {
            path: path.to_owned(),
        };
        let item = OperationItemRecord {
            item_key: operation_item_key(&target).unwrap(),
            state: "completed".into(),
            target_json: serde_json::to_string(&target).unwrap(),
            payload_json: json!({
                "status": "completed",
                "operation": PrivilegedOperation::QuarantineFile { operation_id: "op".into(), path: path.into() },
                "result": result
            }).to_string(),
            updated_epoch_seconds: 42,
        };
        (target, item)
    }

    #[test]
    fn counts_only_verified_moved_files_and_not_missing_targets() {
        let key = operation_item_key(&CleanupTarget::File {
            path: "a.tmp".into(),
        })
        .unwrap();
        let (a, first) = record(
            "a.tmp",
            json!({"file_backup": {
                "operation_id": "op", "item_key": key, "backup_id": stable_hex_digest(format!("op:{key}").as_bytes()),
                "original_path": "a.tmp", "format_version": 1, "original_is_directory": false,
                "created_epoch_seconds":42, "entries":[{"relative_path":"content", "is_directory":false,
                "size_bytes":20, "readonly":false, "sha256":"5a".repeat(32) }]
            }}),
        );
        let (b, second) = record(
            "b.tmp",
            json!({"recycle_bin":{
                "disposition":"recycle_bin", "receipt":{"original_path":"b.tmp",
                "recycled_path":"$R", "info_path":"$I", "size_bytes":12}
            }}),
        );
        let (c, third) = record(
            "c.tmp",
            json!({"file_backup":{"status":"already_absent","path":"c.tmp"}}),
        );
        assert_eq!(
            Receipt::from_records("op", &[a, b, c], &[third, second, first]),
            Some(Receipt {
                outcomes: vec![Outcome::Vault(20), Outcome::RecycleBin(12), Outcome::Absent],
                ..Receipt::default()
            })
        );
    }

    #[test]
    fn unknown_skipped_or_mismatched_results_never_become_success() {
        let (a, mut item) = record(
            "a.tmp",
            json!({"file_backup":{"status":"already_absent","path":"a.tmp"}}),
        );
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
            json!({"file_backup":{"status":"already_absent","path":"b.tmp"}}),
            json!({"recycle_bin":{"disposition":"recycle_bin","receipt":{}}}),
            json!({"file_backup":42}),
        ] {
            let (_, bad) = record("a.tmp", unsupported);
            assert!(Receipt::from_records("op", targets, &[bad]).is_none());
        }
    }

    #[test]
    fn partial_journal_keeps_exact_order_without_inventing_moved_files() {
        let (a, first) = record(
            "a.tmp",
            json!({"recycle_bin":{
                "disposition":"recycle_bin",
                "receipt":{"original_path":"a.tmp","recycled_path":"$R",
                "info_path":"$I","size_bytes":12}
            }}),
        );
        let (b, mut second) = record("b.tmp", json!({}));
        second.state = "failed".into();
        let (c, mut third) = record("c.tmp", json!({}));
        third.state = "pending".into();
        let targets = [a, b, c];
        let receipt = Receipt::from_records("op", &targets, &[third, first, second]).unwrap();
        assert_eq!(
            receipt.outcomes,
            [
                Outcome::RecycleBin(12),
                Outcome::Failed,
                Outcome::NotCompleted
            ]
        );
        assert_eq!(
            receipt.totals(),
            Some(Totals {
                moved: 1,
                recycled: 1,
                failed: 1,
                not_completed: 1,
                bytes: 12,
                ..Totals::default()
            })
        );
    }

    #[test]
    fn overflow_or_unrecognized_state_fails_closed() {
        let too_many = Receipt {
            outcomes: vec![Outcome::Vault(u64::MAX), Outcome::RecycleBin(1)],
            ..Receipt::default()
        };
        assert!(too_many.totals().is_none());
        let (target, mut item) = record("unsafe.tmp", json!({}));
        item.state = "in_progress".into();
        assert!(Receipt::from_records("op", &[target], &[item]).is_none());
    }

    #[test]
    fn journal_digest_order_cannot_switch_the_file_that_moves() {
        use wcleaner_core::{AccountScope, Module, OperationPlan, ScanIntensity};
        use wcleaner_storage::{OperationItemState, OperationState, Store};

        let (moved, evidence) = record(
            "moved.tmp",
            json!({
                "recycle_bin":{
                    "disposition":"recycle_bin",
                    "receipt":{"original_path":"moved.tmp","recycled_path":"$R-fixture",
                    "info_path":"$I-fixture","size_bytes":2048}
                }
            }),
        );
        let busy = CleanupTarget::File {
            path: "held.tmp".into(),
        };
        let not_run = CleanupTarget::File {
            path: "later.tmp".into(),
        };
        let plan = OperationPlan {
            id: "op".into(),
            module: Module::JunkFiles,
            account_scope: AccountScope::CurrentUser,
            scan_intensity: Some(ScanIntensity::Safe),
            targets: vec![busy.clone(), moved.clone(), not_run],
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
                &moved,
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
                Outcome::RecycleBin(2048),
                Outcome::NotCompleted
            ]
        );
        assert_eq!(receipt.totals().unwrap().bytes, 2048);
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
