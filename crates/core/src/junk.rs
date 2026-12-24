//! Refusals that a junk cleanup may step over. Each one is reported *before*
//! the file was touched, so the other reviewed files can still go ahead.
//! Never infer that it is safe to continue from localized OS messages, a
//! vault I/O error, or an interrupted worker.
use crate::{CleanupTarget, PrivilegedOperation};
use serde_json::{Value, json};

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum Refusal {
    /// Another program holds the file (`ERROR_SHARING_VIOLATION` or
    /// `ERROR_LOCK_VIOLATION`).
    InUse,
    /// Windows did not let this user delete the file.
    AccessDenied,
    /// The file is no longer the one that was reviewed.
    Changed,
}

impl Refusal {
    pub fn from_os_error(os_error: i32) -> Option<Self> {
        match os_error {
            32 | 33 => Some(Self::InUse),
            5 => Some(Self::AccessDenied),
            _ => None,
        }
    }

    fn describe(self) -> (&'static str, &'static str) {
        match self {
            Self::InUse => (
                "source_in_use",
                "File in use. Close the app using it and rescan.",
            ),
            Self::AccessDenied => (
                "access_denied",
                "Windows didn't allow this file to be deleted. It was left in place.",
            ),
            Self::Changed => (
                "changed",
                "The file changed after you reviewed it. It was left in place. Rescan to review it again.",
            ),
        }
    }
}

/// The worker's answer when it left a reviewed junk file alone. Only the
/// permanent junk deletion can use the kinds other than `InUse`.
pub fn refuse(operation: &PrivilegedOperation, refusal: Refusal) -> Option<Value> {
    let allowed = match operation {
        PrivilegedOperation::DeleteJunkFile { .. } => true,
        PrivilegedOperation::QuarantineFile { .. } => refusal == Refusal::InUse,
        _ => false,
    };
    let (kind, detail) = refusal.describe();
    allowed.then(|| {
        json!({
            "status": "failed",
            "operation": operation,
            "junk_preflight": {"kind": kind},
            "detail": detail
        })
    })
}

/// Require the entire refusal, including exact operation and file, to match.
/// An unknown response shape or evidence of a later stage must fail closed.
pub fn refusal(operation_id: &str, target: &CleanupTarget, error: &Value) -> Option<Refusal> {
    let operation = match target {
        CleanupTarget::JunkFile {
            path,
            size_bytes,
            modified_unix_seconds,
        } => PrivilegedOperation::DeleteJunkFile {
            operation_id: operation_id.to_owned(),
            path: path.clone(),
            size_bytes: *size_bytes,
            modified_unix_seconds: *modified_unix_seconds,
        },
        CleanupTarget::File { path } => PrivilegedOperation::QuarantineFile {
            operation_id: operation_id.to_owned(),
            path: path.clone(),
        },
        _ => return None,
    };
    [Refusal::InUse, Refusal::AccessDenied, Refusal::Changed]
        .into_iter()
        .find(|kind| refuse(&operation, *kind).as_ref() == Some(error))
}

#[cfg(test)]
mod tests {
    use super::*;

    fn junk(path: &str) -> CleanupTarget {
        CleanupTarget::JunkFile {
            path: path.into(),
            size_bytes: 7,
            modified_unix_seconds: Some(9),
        }
    }

    fn delete(path: &str) -> PrivilegedOperation {
        PrivilegedOperation::DeleteJunkFile {
            operation_id: "op".into(),
            path: path.into(),
            size_bytes: 7,
            modified_unix_seconds: Some(9),
        }
    }

    #[test]
    fn only_exact_preflight_refusals_are_recoverable() {
        let target = junk("a.tmp");
        for kind in [Refusal::InUse, Refusal::AccessDenied, Refusal::Changed] {
            let error = refuse(&delete("a.tmp"), kind).unwrap();
            assert_eq!(refusal("op", &target, &error), Some(kind));
            assert_eq!(refusal("other", &target, &error), None);
            assert_eq!(refusal("op", &junk("b.tmp"), &error), None);
            assert_eq!(
                refusal(
                    "op",
                    &CleanupTarget::File {
                        path: "a.tmp".into()
                    },
                    &error
                ),
                None
            );
            assert_eq!(
                refusal(
                    "op",
                    &CleanupTarget::JunkFile {
                        path: "a.tmp".into(),
                        size_bytes: 8,
                        modified_unix_seconds: Some(9),
                    },
                    &error
                ),
                None
            );
            for field in ["status", "operation", "junk_preflight", "result", "detail"] {
                let mut invalid = error.clone();
                invalid[field] = Value::Null;
                assert_eq!(refusal("op", &target, &invalid), None);
            }
        }
        for vague in [
            json!("io failed (os error 32)"),
            json!({"junk_preflight": {"kind": "source_in_use"}}),
        ] {
            assert_eq!(refusal("op", &target, &vague), None);
        }
    }

    #[test]
    fn a_quarantined_file_can_only_be_skipped_when_in_use() {
        let operation = PrivilegedOperation::QuarantineFile {
            operation_id: "op".into(),
            path: "a.tmp".into(),
        };
        let target = CleanupTarget::File {
            path: "a.tmp".into(),
        };
        let error = refuse(&operation, Refusal::InUse).unwrap();
        assert_eq!(refusal("op", &target, &error), Some(Refusal::InUse));
        assert!(refuse(&operation, Refusal::AccessDenied).is_none());
        assert!(refuse(&operation, Refusal::Changed).is_none());
        assert_eq!(Refusal::from_os_error(112), None);
    }
}
