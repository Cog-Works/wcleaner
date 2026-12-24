//! The journal is ordered by item digest, not execution order. Prefer the
//! failure that stopped the queue over previously recorded busy files.
use serde_json::Value;
use wcleaner_core::{CleanupTarget, junk::Refusal};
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
    let mut busy = Vec::new();
    let mut denied = Vec::new();
    let mut changed = Vec::new();
    for item in items.iter().filter(|item| item.state == "failed") {
        let Ok(target) = serde_json::from_str::<CleanupTarget>(&item.target_json) else {
            return Some("Cannot identify the failed file. Rescan before retrying.".into());
        };
        let CleanupTarget::JunkFile { path, .. } = &target else {
            return None;
        };
        let name = line(path.rsplit(['/', '\\']).next().unwrap_or_default(), 56);
        let payload: Value = serde_json::from_str(&item.payload_json).unwrap_or_default();
        let error = &payload["error"];
        match wcleaner_core::junk::refusal(operation_id, &target, error) {
            Some(Refusal::InUse) => busy.push(name),
            Some(Refusal::AccessDenied) => denied.push(name),
            Some(Refusal::Changed) => changed.push(name),
            None => {
                let detail = worker_detail(error)
                    .map(|text| line(&text.replace(path, &name), 180))
                    .filter(|text| !text.is_empty())
                    .unwrap_or_else(|| "Worker error unavailable. Rescan before retrying.".into());
                return Some(format!("{name}: {detail}"));
            }
        }
    }
    let parts = [
        (
            busy,
            "in use",
            "Close the app using it and rescan to try again.",
        ),
        (denied, "protected by Windows", "Left in place."),
        (changed, "changed since the review", "Rescan to see it."),
    ]
    .into_iter()
    .filter(|(names, ..)| !names.is_empty())
    .map(|(names, reason, advice)| {
        format!("{} {reason}, including {}. {advice}", names.len(), names[0])
    })
    .collect::<Vec<_>>();
    (!parts.is_empty()).then(|| parts.join(" "))
}

#[cfg(test)]
mod tests {
    use super::*;
    use serde_json::json;
    use wcleaner_core::PrivilegedOperation;

    fn path(name: &str) -> String {
        format!(r"C:\Users\Private\Temp\{name}")
    }

    fn failure(name: &str, error: Value) -> OperationItemRecord {
        let target = CleanupTarget::JunkFile {
            path: path(name),
            size_bytes: 3,
            modified_unix_seconds: None,
        };
        OperationItemRecord {
            item_key: wcleaner_storage::operation_item_key(&target).unwrap(),
            state: "failed".into(),
            target_json: serde_json::to_string(&target).unwrap(),
            payload_json: json!({"error": error}).to_string(),
            updated_epoch_seconds: 1,
        }
    }

    fn refused(name: &str, refusal: Refusal) -> OperationItemRecord {
        let operation = PrivilegedOperation::DeleteJunkFile {
            operation_id: "op".into(),
            path: path(name),
            size_bytes: 3,
            modified_unix_seconds: None,
        };
        failure(
            name,
            wcleaner_core::junk::refuse(&operation, refusal).unwrap(),
        )
    }

    #[test]
    fn shows_failed_item_not_first_key_and_omits_paths_and_control_characters() {
        let mut completed = failure("wrong.tmp", json!("not a failure"));
        completed.state = "completed".into();
        let worker = json!({"operation":"sensitive payload","status":"failed","detail":"File check\r\nfailed (os error 5)"});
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
    fn says_why_each_file_stayed_and_prioritizes_hard_stops() {
        let busy = |name: &str| refused(name, Refusal::InUse);
        let message = failure_detail(
            "op",
            &[
                busy("one.tmp"),
                busy("two.tmp"),
                refused("three.tmp", Refusal::AccessDenied),
                refused("four.tmp", Refusal::Changed),
            ],
        )
        .unwrap();
        assert!(message.contains("2 in use, including one.tmp"));
        assert!(message.contains("1 protected by Windows, including three.tmp"));
        assert!(message.contains("1 changed since the review, including four.tmp"));
        assert!(!message.contains("Private"));
        let error = failure("other.tmp", json!("IPC connection lost"));
        let message = failure_detail("op", &[busy("one.tmp"), error]).unwrap();
        assert_eq!(message, "other.tmp: IPC connection lost");
        assert!(failure_detail("op", &[]).is_none());
    }
}
