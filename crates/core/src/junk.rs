//! The only recoverable junk failure is an exclusive-open refusal *before*
//! quarantine. Never infer that it is safe to continue from localized OS
//! messages, a vault I/O error, or an interrupted worker.
use crate::{CleanupTarget, PrivilegedOperation};
use serde_json::{Value, json};

pub fn source_in_use(operation: &PrivilegedOperation, os_error: i32) -> Option<Value> {
    if !matches!(operation, PrivilegedOperation::QuarantineFile { .. })
        || !matches!(os_error, 32 | 33)
    {
        return None;
    }
    Some(json!({
        "status": "failed",
        "operation": operation,
        "junk_preflight": {"kind": "source_in_use", "os_error": os_error},
        "detail": format!("File in use (os error {os_error}). Close the app using it and rescan.")
    }))
}

/// Require the entire refusal, including exact operation and file, to match.
/// An unknown response shape or evidence of a later stage must fail closed.
pub fn is_source_in_use(operation_id: &str, target: &CleanupTarget, error: &Value) -> bool {
    let CleanupTarget::File { path } = target else {
        return false;
    };
    let Some(code) = error["junk_preflight"]["os_error"].as_i64() else {
        return false;
    };
    let Ok(code) = i32::try_from(code) else {
        return false;
    };
    let operation = PrivilegedOperation::QuarantineFile {
        operation_id: operation_id.to_owned(),
        path: path.clone(),
    };
    source_in_use(&operation, code).as_ref() == Some(error)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn only_exact_preflight_locks_are_recoverable() {
        let target = CleanupTarget::File {
            path: "a.tmp".into(),
        };
        let operation = PrivilegedOperation::QuarantineFile {
            operation_id: "op".into(),
            path: "a.tmp".into(),
        };
        for code in [32, 33] {
            let error = source_in_use(&operation, code).unwrap();
            assert!(is_source_in_use("op", &target, &error));
            assert!(!is_source_in_use("other", &target, &error));
            assert!(!is_source_in_use(
                "op",
                &CleanupTarget::File {
                    path: "b.tmp".into()
                },
                &error
            ));
            assert!(!is_source_in_use(
                "op",
                &CleanupTarget::Directory {
                    path: "a.tmp".into()
                },
                &error
            ));
            for field in ["status", "operation", "junk_preflight", "result", "detail"] {
                let mut invalid = error.clone();
                invalid[field] = Value::Null;
                assert!(!is_source_in_use("op", &target, &invalid));
            }
        }
        assert!(source_in_use(&operation, 5).is_none());
        assert!(!is_source_in_use(
            "op",
            &target,
            &json!("io failed (os error 32)")
        ));
        assert!(!is_source_in_use(
            "op",
            &target,
            &json!({"junk_preflight": {"os_error": 32}})
        ));
    }
}
