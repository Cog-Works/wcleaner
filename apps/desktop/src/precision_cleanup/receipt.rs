//! A completed item can mean “already absent”. Only count removals with
//! matching recovery evidence. Worker payloads do not measure free space.
use std::collections::BTreeMap;
use wcleaner_core::{CleanupTarget, PrivilegedOperation, stable_hex_digest};
use wcleaner_storage::{OperationItemRecord, operation_item_key};

#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub(crate) struct Receipt {
    pub sizes: Vec<u64>,
    pub recycled: usize,
    pub absent: usize,
}

impl Receipt {
    pub(crate) fn from_records(
        operation: &str,
        targets: &[CleanupTarget],
        records: Vec<OperationItemRecord>,
    ) -> Option<Self> {
        if operation.is_empty() || targets.is_empty() || records.len() != targets.len() {
            return None;
        }
        let mut items = records
            .into_iter()
            .map(|record| (record.item_key.clone(), record))
            .collect::<BTreeMap<_, _>>();
        let mut receipt = Self::default();
        for target in targets {
            let CleanupTarget::File { path } = target else {
                return None;
            };
            let item = items.remove(&operation_item_key(target).ok()?)?;
            if item.state != "completed"
                || serde_json::from_str::<CleanupTarget>(&item.target_json).ok()? != *target
            {
                return None;
            }
            let payload: serde_json::Value = serde_json::from_str(&item.payload_json).ok()?;
            let command =
                serde_json::from_value::<PrivilegedOperation>(payload["operation"].clone()).ok()?;
            if payload["status"] != "completed"
                || !matches!(
                    command, PrivilegedOperation::QuarantineFile { operation_id, path: recorded }
                        if operation_id == operation && recorded == *path
                )
            {
                return None;
            }
            let result = payload.get("result")?;
            let bytes = match (result.get("file_backup"), result.get("recycle_bin")) {
                (Some(backup), None) if backup["status"] == "already_absent" => {
                    if backup["path"].as_str() != Some(path.as_str()) {
                        return None;
                    }
                    receipt.absent += 1;
                    continue;
                }
                (Some(backup), None) => {
                    let manifest: wcleaner_backup::BackupManifest =
                        serde_json::from_value(backup.clone()).ok()?;
                    let [entry] = manifest.entries.as_slice() else {
                        return None;
                    };
                    if manifest.format_version != 1
                        || manifest.operation_id != operation
                        || manifest.original_path != *path
                        || manifest.item_key != item.item_key
                        || manifest.original_is_directory
                        || manifest.backup_id
                            != stable_hex_digest(
                                format!("{operation}:{}", item.item_key).as_bytes(),
                            )
                        || entry.is_directory
                        || entry.relative_path != "content"
                        || entry.sha256.as_ref().is_none_or(|digest| {
                            digest.len() != 64 || !digest.bytes().all(|b| b.is_ascii_hexdigit())
                        })
                    {
                        return None;
                    }
                    entry.size_bytes
                }
                (None, Some(recycle)) if recycle["disposition"] == "recycle_bin" => {
                    let proof: wcleaner_backup::RecycleBinReceipt =
                        serde_json::from_value(recycle["receipt"].clone()).ok()?;
                    if proof.original_path != *path
                        || proof.recycled_path.is_empty()
                        || proof.info_path.is_empty()
                    {
                        return None;
                    }
                    receipt.recycled += 1;
                    proof.size_bytes
                }
                _ => return None,
            };
            receipt.sizes.push(bytes);
        }
        receipt
            .sizes
            .iter()
            .try_fold(0u64, |sum, n| sum.checked_add(*n))?;
        Some(receipt)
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
            Receipt::from_records("op", &[a, b, c], vec![third, second, first]),
            Some(Receipt {
                sizes: vec![20, 12],
                recycled: 1,
                absent: 1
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
        assert!(Receipt::from_records("op", targets, vec![]).is_none());
        assert!(Receipt::from_records("other", targets, vec![item.clone()]).is_none());
        assert!(
            Receipt::from_records(
                "op",
                &[a.clone(), a.clone()],
                vec![item.clone(), item.clone()]
            )
            .is_none()
        );
        item.state = "skipped".into();
        assert!(Receipt::from_records("op", targets, vec![item]).is_none());
        for unsupported in [
            json!({}),
            json!({"file_backup":{"status":"already_absent","path":"b.tmp"}}),
            json!({"recycle_bin":{"disposition":"recycle_bin","receipt":{}}}),
            json!({"file_backup":42}),
        ] {
            let (_, bad) = record("a.tmp", unsupported);
            assert!(Receipt::from_records("op", targets, vec![bad]).is_none());
        }
    }
}
