//! The journal is ordered by item digest, not execution order. Prefer the
//! failure that stopped the queue over previously recorded busy files.
use serde_json::Value;
use wcleaner_core::CleanupTarget;
use wcleaner_storage::OperationItemRecord;

fn line(input: &str, limit: usize) -> String {
    input
        .chars()
        .map(|ch| {
            if ch.is_control() || matches!(ch, '\u{202a}'..='\u{202e}' | '\u{2066}'..='\u{2069}') {
                ' '
            } else {
                ch
            }
        })
        .take(limit)
        .collect::<String>()
        .trim()
        .to_owned()
}

fn worker_detail(error: &Value) -> Option<String> {
    if let Some(detail) = error["detail"].as_str() {
        return Some(detail.to_string());
    }
    let text = error.as_str()?;
    if let Some(wire) = text.strip_prefix("elevated worker failed approved item: ") {
        // Older workers embedded the entire operation, including the path,
        // in a string. Never dump that envelope into the status strip.
        let response: Value = serde_json::from_str(wire).ok()?;
        return response["detail"].as_str().map(str::to_owned);
    }
    Some(text.to_owned())
}

pub(crate) fn failure_detail(operation_id: &str, items: &[OperationItemRecord]) -> Option<String> {
    let mut busy = 0;
    let mut first_busy = None;
    for item in items.iter().filter(|item| item.state == "failed") {
        let Ok(target) = serde_json::from_str::<CleanupTarget>(&item.target_json) else {
            return Some("Cannot identify the failed file. Rescan before retrying.".into());
        };
        let CleanupTarget::File { path } = &target else {
            return None;
        };
        let name = line(path.rsplit(['/', '\\']).next().unwrap_or_default(), 56);
        let payload: Value = serde_json::from_str(&item.payload_json).unwrap_or_default();
        let error = &payload["error"];
        if wcleaner_core::junk::is_source_in_use(operation_id, &target, error) {
            busy += 1;
            first_busy.get_or_insert(name);
            continue;
        }
        let detail = worker_detail(error)
            .map(|text| line(&text.replace(path, &name), 180))
            .filter(|text| !text.is_empty())
            .unwrap_or_else(|| "Worker error unavailable. Rescan before retrying.".into());
        return Some(format!("{name}: {detail}"));
    }
    first_busy.map(|name| {
        format!("{busy} in use, including {name}. Close the app using the file and rescan.")
    })
}

#[cfg(test)]
mod tests {
    use super::*;
    use serde_json::json;
    use wcleaner_core::PrivilegedOperation;

    fn failure(name: &str, error: Value) -> OperationItemRecord {
        let target = CleanupTarget::File {
            path: format!(r"C:\Users\Private\Temp\{name}"),
        };
        OperationItemRecord {
            item_key: wcleaner_storage::operation_item_key(&target).unwrap(),
            state: "failed".into(),
            target_json: serde_json::to_string(&target).unwrap(),
            payload_json: json!({"error": error}).to_string(),
            updated_epoch_seconds: 1,
        }
    }

    #[test]
    fn shows_failed_item_not_first_key_and_omits_paths_and_control_characters() {
        let mut completed = failure("wrong.tmp", json!("not a failure"));
        completed.state = "completed".into();
        let worker = json!({"operation":"sensitive payload","status":"failed","detail":"Backup vault\r\nfailed (os error 5)"});
        let failed = failure(
            "actual.tmp",
            json!(format!("elevated worker failed approved item: {worker}")),
        );
        let detail = failure_detail("op", &[completed, failed]).unwrap();
        assert!(detail.contains("actual.tmp") && detail.contains("os error 5"));
        assert!(!detail.contains("sensitive") && !detail.contains("Private"));
        assert!(!detail.contains("wrong") && !detail.contains(['\r', '\n']));
    }

    #[test]
    fn counts_busy_items_and_prioritizes_hard_stops() {
        let busy = |name: &str| {
            failure(
                name,
                wcleaner_core::junk::source_in_use(
                    &PrivilegedOperation::QuarantineFile {
                        operation_id: "op".into(),
                        path: format!(r"C:\Users\Private\Temp\{name}"),
                    },
                    32,
                )
                .unwrap(),
            )
        };
        let message = failure_detail("op", &[busy("one.tmp"), busy("two.tmp")]).unwrap();
        assert!(message.contains("2 in use") && message.contains("rescan"));
        let error = failure("other.tmp", json!("IPC connection lost"));
        let message = failure_detail("op", &[busy("one.tmp"), error]).unwrap();
        assert_eq!(message, "other.tmp: IPC connection lost");
        assert!(failure_detail("op", &[]).is_none());
    }
}
