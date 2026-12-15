use std::collections::BTreeMap;
use std::path::Path;

use regex::Regex;
use serde::{Deserialize, Serialize};
use serde_json::{Map, Value};
use sha2::{Digest, Sha256};
use thiserror::Error;
use wcleaner_storage::{OperationHistoryRecord, ReadOnlyStore};

pub const DIAGNOSTIC_SCHEMA_VERSION: u32 = 1;
pub const OPERATION_HISTORY_SECTION_ID: &str = "operation-history";
const MAX_OPERATION_ITEM_ERRORS: usize = 100;

#[derive(Clone, Debug, Eq, PartialEq, Serialize, Deserialize)]
pub struct DiagnosticApplication {
    pub name: String,
    pub version: String,
    pub commit: Option<String>,
}

#[derive(Clone, Debug, Eq, PartialEq, Serialize, Deserialize)]
pub struct DiagnosticSystem {
    pub os_product: String,
    pub os_version: String,
    pub os_build: u32,
    pub architecture: String,
    pub machine_name: Option<String>,
}

#[derive(Clone, Debug, Eq, PartialEq, Serialize, Deserialize)]
#[serde(tag = "kind", rename_all = "kebab-case")]
pub enum DiagnosticEntry {
    Text {
        label: String,
        value: String,
    },
    Operation {
        operation_id: String,
        status: String,
        summary: String,
    },
    Error {
        operation_id: Option<String>,
        code: String,
        message: String,
    },
}

#[derive(Clone, Debug, Eq, PartialEq, Serialize, Deserialize)]
pub struct DiagnosticSection {
    pub section_id: String,
    pub title: String,
    pub entries: Vec<DiagnosticEntry>,
}

#[derive(Clone, Debug, Eq, PartialEq, Serialize, Deserialize)]
pub struct DiagnosticExport {
    pub schema_version: u32,
    pub export_id: String,
    pub generated_epoch_seconds: u64,
    pub application: DiagnosticApplication,
    pub system: DiagnosticSystem,
    pub sections: Vec<DiagnosticSection>,
    pub redaction_counts: BTreeMap<String, usize>,
}

#[derive(Clone, Debug, Eq, PartialEq, Serialize, Deserialize)]
pub struct DiagnosticInput {
    pub export_id: String,
    pub generated_epoch_seconds: u64,
    pub application: DiagnosticApplication,
    pub system: DiagnosticSystem,
    pub user_names: Vec<String>,
    pub sections: Vec<DiagnosticSection>,
}

#[derive(Clone, Debug, Eq, PartialEq)]
pub struct ReviewApproval {
    digest: String,
}

#[derive(Clone, Debug)]
pub struct PreparedDiagnosticExport {
    pub export: DiagnosticExport,
    pub review_text: String,
    canonical_json: Vec<u8>,
    approval: ReviewApproval,
}

impl PreparedDiagnosticExport {
    pub fn approval(&self) -> ReviewApproval {
        self.approval.clone()
    }

    pub fn canonical_json(&self) -> &[u8] {
        &self.canonical_json
    }
}

#[derive(Debug, Error)]
pub enum DiagnosticError {
    #[error("invalid diagnostic input: {0}")]
    InvalidInput(String),
    #[error("diagnostic approval does not match the reviewed export")]
    ApprovalMismatch,
    #[error(transparent)]
    Json(#[from] serde_json::Error),
    #[error(transparent)]
    Io(#[from] std::io::Error),
    #[error(transparent)]
    Storage(#[from] wcleaner_storage::StorageError),
}

pub fn prepare_export(input: DiagnosticInput) -> Result<PreparedDiagnosticExport, DiagnosticError> {
    validate_input(&input)?;
    let mut redactor = Redactor::new(&input);
    let export = DiagnosticExport {
        schema_version: DIAGNOSTIC_SCHEMA_VERSION,
        export_id: input.export_id.clone(),
        generated_epoch_seconds: input.generated_epoch_seconds,
        application: input.application.clone(),
        system: input.system.clone(),
        sections: input.sections.clone(),
        redaction_counts: BTreeMap::new(),
    };
    let redacted = redactor.redact_value(serde_json::to_value(export)?);
    let mut export: DiagnosticExport = serde_json::from_value(redacted)?;
    export.redaction_counts = redactor.counts.clone();
    let canonical_json = serde_json::to_vec_pretty(&export)?;
    let review_text = format!(
        "Review this diagnostic export before sharing it. Redactions applied: {:?}\n\n{}",
        export.redaction_counts,
        String::from_utf8_lossy(&canonical_json)
    );
    let approval = ReviewApproval {
        digest: digest_bytes(&canonical_json),
    };
    Ok(PreparedDiagnosticExport {
        export,
        review_text,
        canonical_json,
        approval,
    })
}

pub fn write_approved_export(
    path: &Path,
    prepared: &PreparedDiagnosticExport,
    approval: &ReviewApproval,
) -> Result<(), DiagnosticError> {
    if approval.digest != digest_bytes(&prepared.canonical_json) {
        return Err(DiagnosticError::ApprovalMismatch);
    }
    if let Some(parent) = path.parent() {
        std::fs::create_dir_all(parent)?;
    }
    let file_name = path
        .file_name()
        .and_then(|name| name.to_str())
        .unwrap_or("diagnostics.json");
    let temporary = path.with_file_name(format!("{file_name}.tmp-{}", std::process::id()));
    write_durable_file(&temporary, &prepared.canonical_json)?;
    let replace_result = replace_temporary_file(&temporary, path);
    if replace_result.is_err() {
        let _ = std::fs::remove_file(&temporary);
    }
    replace_result?;
    sync_parent_directory(path)?;
    Ok(())
}

fn write_durable_file(path: &Path, bytes: &[u8]) -> std::io::Result<()> {
    let mut options = std::fs::OpenOptions::new();
    options.write(true).create(true).truncate(true);
    #[cfg(windows)]
    {
        use std::os::windows::fs::OpenOptionsExt as _;
        use windows_sys::Win32::Storage::FileSystem::FILE_FLAG_WRITE_THROUGH;
        options.custom_flags(FILE_FLAG_WRITE_THROUGH);
    }
    let mut file = options.open(path)?;
    use std::io::Write as _;
    file.write_all(bytes)?;
    file.sync_all()
}

fn sync_parent_directory(path: &Path) -> std::io::Result<()> {
    let Some(parent) = path
        .parent()
        .filter(|parent| !parent.as_os_str().is_empty())
    else {
        return Ok(());
    };
    #[cfg(windows)]
    {
        use std::os::windows::fs::OpenOptionsExt as _;
        use windows_sys::Win32::Storage::FileSystem::FILE_FLAG_BACKUP_SEMANTICS;
        let directory = std::fs::OpenOptions::new()
            .write(true)
            .custom_flags(FILE_FLAG_BACKUP_SEMANTICS)
            .open(parent)?;
        directory.sync_all()
    }
    #[cfg(not(windows))]
    {
        std::fs::File::open(parent)?.sync_all()
    }
}

#[cfg(windows)]
fn replace_temporary_file(temporary: &Path, path: &Path) -> std::io::Result<()> {
    use std::os::windows::ffi::OsStrExt;

    use windows_sys::Win32::Storage::FileSystem::{
        MOVEFILE_REPLACE_EXISTING, MOVEFILE_WRITE_THROUGH, MoveFileExW,
    };

    fn wide(path: &Path) -> Vec<u16> {
        path.as_os_str().encode_wide().chain(Some(0)).collect()
    }

    let source = wide(temporary);
    let destination = wide(path);
    // SAFETY: both pointers reference null-terminated UTF-16 buffers that live for the call.
    // Same-directory replacement uses the documented replace-existing and write-through flags.
    let moved = unsafe {
        MoveFileExW(
            source.as_ptr(),
            destination.as_ptr(),
            MOVEFILE_REPLACE_EXISTING | MOVEFILE_WRITE_THROUGH,
        )
    };
    if moved == 0 {
        Err(std::io::Error::last_os_error())
    } else {
        Ok(())
    }
}

#[cfg(not(windows))]
fn replace_temporary_file(temporary: &Path, path: &Path) -> std::io::Result<()> {
    std::fs::rename(temporary, path)
}

pub fn operation_history_section_from_store(
    path: impl AsRef<Path>,
    limit: usize,
) -> Result<DiagnosticSection, DiagnosticError> {
    let store = ReadOnlyStore::open_existing(path)?;
    let records = store.operation_history(limit)?;
    let unfinished_count = store.unfinished_operations()?.len();
    let mut section = operation_history_section(&records);
    section.entries.push(DiagnosticEntry::Text {
        label: "unfinished-operation-count".into(),
        value: unfinished_count.to_string(),
    });
    Ok(section)
}

pub fn operation_history_section(records: &[OperationHistoryRecord]) -> DiagnosticSection {
    let mut entries = Vec::new();
    let mut item_errors = 0usize;
    let mut omitted_item_errors = 0usize;
    for record in records {
        let total = record.items.len();
        let completed = count_item_state(record, "completed");
        let failed = count_item_state(record, "failed");
        let interrupted = count_item_state(record, "interrupted");
        let pending_restart = count_item_state(record, "pending_restart");
        entries.push(DiagnosticEntry::Operation {
            operation_id: record.operation_id.clone(),
            status: record.state.clone(),
            summary: format!(
                "module={} scope={} created={} updated={} items={} completed={} failed={} interrupted={} pending-restart={}",
                record.module,
                record.account_scope,
                record.created_epoch_seconds,
                record.updated_epoch_seconds,
                total,
                completed,
                failed,
                interrupted,
                pending_restart
            ),
        });
        for item in record.items.iter().filter(|item| {
            matches!(
                item.state.as_str(),
                "failed" | "interrupted" | "pending_restart"
            )
        }) {
            if item_errors >= MAX_OPERATION_ITEM_ERRORS {
                omitted_item_errors += 1;
                continue;
            }
            item_errors += 1;
            let detail = item_payload_detail(&item.payload_json)
                .map(|detail| format!("; {detail}"))
                .unwrap_or_default();
            entries.push(DiagnosticEntry::Error {
                operation_id: Some(record.operation_id.clone()),
                code: format!("operation-item-{}", item.state),
                message: format!(
                    "operation item {} ended in state {}{}",
                    item_key_reference(&item.item_key),
                    item.state,
                    detail
                ),
            });
        }
    }
    if omitted_item_errors != 0 {
        entries.push(DiagnosticEntry::Text {
            label: "omitted-operation-item-errors".into(),
            value: omitted_item_errors.to_string(),
        });
    }
    DiagnosticSection {
        section_id: OPERATION_HISTORY_SECTION_ID.into(),
        title: "Operation history".into(),
        entries,
    }
}

fn item_payload_detail(payload_json: &str) -> Option<String> {
    let Ok(Value::Object(payload)) = serde_json::from_str::<Value>(payload_json) else {
        return None;
    };
    let details = ["error", "reason", "message"]
        .iter()
        .filter_map(|key| {
            payload
                .get(*key)
                .and_then(Value::as_str)
                .map(str::trim)
                .filter(|value| !value.is_empty())
                .map(|value| format!("{key}={}", bounded_detail_text(value)))
        })
        .collect::<Vec<_>>();
    (!details.is_empty()).then(|| details.join("; "))
}

fn bounded_detail_text(value: &str) -> String {
    let mut normalized = String::new();
    let mut pending_space = false;
    for character in value.chars() {
        if character.is_control() || character.is_whitespace() {
            pending_space = !normalized.is_empty();
        } else {
            if pending_space {
                normalized.push(' ');
                pending_space = false;
            }
            normalized.push(character);
        }
        if normalized.chars().count() >= 180 {
            normalized.push_str("...");
            break;
        }
    }
    normalized
}

fn count_item_state(record: &OperationHistoryRecord, state: &str) -> usize {
    record
        .items
        .iter()
        .filter(|item| item.state == state)
        .count()
}

fn item_key_reference(item_key: &str) -> String {
    item_key.chars().take(12).collect()
}

fn validate_input(input: &DiagnosticInput) -> Result<(), DiagnosticError> {
    let invalid = |detail: &str| DiagnosticError::InvalidInput(detail.into());
    if input.export_id.trim().is_empty()
        || input.application.name.trim().is_empty()
        || input.application.version.trim().is_empty()
        || input.system.os_product.trim().is_empty()
        || input.system.os_version.trim().is_empty()
        || input.system.architecture.trim().is_empty()
    {
        return Err(invalid(
            "export, application, and system identity must be non-empty",
        ));
    }
    let mut sections = std::collections::BTreeSet::new();
    for section in &input.sections {
        if section.section_id.trim().is_empty() || section.title.trim().is_empty() {
            return Err(invalid("diagnostic sections require ids and titles"));
        }
        if !sections.insert(section.section_id.clone()) {
            return Err(invalid("duplicate diagnostic section id"));
        }
    }
    Ok(())
}

fn digest_bytes(bytes: &[u8]) -> String {
    let digest = Sha256::digest(bytes);
    digest.iter().map(|byte| format!("{byte:02x}")).collect()
}

struct Redactor {
    literals: Vec<(String, &'static str, &'static str)>,
    counts: BTreeMap<String, usize>,
}

impl Redactor {
    fn new(input: &DiagnosticInput) -> Self {
        let mut literals = Vec::new();
        if let Some(machine_name) = &input.system.machine_name {
            literals.push((machine_name.clone(), "machine-name", "<machine-name>"));
        }
        for user_name in &input.user_names {
            literals.push((user_name.clone(), "user-name", "<user-name>"));
            literals.push((
                format!("C:\\Users\\{user_name}"),
                "user-profile-path",
                "<user-profile>",
            ));
        }
        literals.retain(|(literal, _, _)| literal.trim().len() >= 3);
        Self {
            literals,
            counts: BTreeMap::new(),
        }
    }

    fn redact_value(&mut self, value: Value) -> Value {
        match value {
            Value::String(text) => Value::String(self.redact_string(&text)),
            Value::Array(values) => Value::Array(
                values
                    .into_iter()
                    .map(|value| self.redact_value(value))
                    .collect(),
            ),
            Value::Object(values) => {
                let mut redacted = Map::new();
                for (key, value) in values {
                    redacted.insert(self.redact_string(&key), self.redact_value(value));
                }
                Value::Object(redacted)
            }
            value => value,
        }
    }

    fn redact_string(&mut self, text: &str) -> String {
        let mut text = text.to_string();
        text = self.replace_regex(
            &text,
            r"(?s)-----BEGIN [A-Z0-9 ]*PRIVATE KEY-----.*?-----END [A-Z0-9 ]*PRIVATE KEY-----",
            "private-key",
            |_| "<redacted-private-key>".into(),
        );
        text = self.replace_regex(
            &text,
            r"(?s)-----BEGIN [A-Z0-9 ]*PRIVATE KEY-----.*",
            "private-key",
            |_| "<redacted-private-key>".into(),
        );
        text = self.replace_regex(
            &text,
            r"(?i)\b(authorization)(\s*[:=]\s*)digest\s+[^\r\n]+",
            "credential",
            |captures| format!("{}{}<redacted-secret>", &captures[1], &captures[2]),
        );
        text = self.replace_regex(
            &text,
            r"(?i)\b(authorization)(\s*[:=]\s*)(?:(bearer|basic|digest)\s+)?([^\s;,&]+)",
            "credential",
            |captures| format!("{}{}<redacted-secret>", &captures[1], &captures[2]),
        );
        text = self.replace_regex(
            &text,
            r"(?i)\b([a-z0-9_-]*(?:password|passphrase|tokens?|secrets?|credentials?|api[-_ ]?key|private[-_ ]?key)[a-z0-9_-]*)(\s*[:=]\s*)([^\s;,&]+)",
            "credential",
            |captures| format!("{}{}<redacted-secret>", &captures[1], &captures[2]),
        );
        text = self.replace_regex(
            &text,
            r"\b(?:gh[pousr]_[A-Za-z0-9_]{20,}|github_pat_[A-Za-z0-9_]{20,}|(?:AKIA|ASIA)[A-Z0-9]{16}|xox[baprs]-[A-Za-z0-9-]{10,}|AIza[0-9A-Za-z_-]{35}|sk-[A-Za-z0-9_-]{20,}|sk_live_[A-Za-z0-9]{16,}|glpat-[A-Za-z0-9_-]{20,}|npm_[A-Za-z0-9]{36}|eyJ[A-Za-z0-9_-]{10,}\.[A-Za-z0-9_-]{10,}\.[A-Za-z0-9_-]{10,})\b",
            "credential",
            |_| "<redacted-token>".into(),
        );
        text = self.replace_regex(
            &text,
            r"(?i)\b[A-Z0-9._%+-]+@[A-Z0-9.-]+\.[A-Z]{2,}\b",
            "email-address",
            |_| "<email-address>".into(),
        );
        text = self.replace_regex(
            &text,
            r"\bS-\d+-\d+(?:-\d+)+\b",
            "security-identifier",
            |_| "<security-identifier>".into(),
        );
        text = self.replace_regex(
            &text,
            r#"\b[A-Za-z]:\\\\(?:[^\\/\r\n\t"{},]+\\\\)*[^\\/\r\n\t"{},]*"#,
            "local-path",
            |_| "<local-path>".into(),
        );
        text = self.replace_regex(&text, r"\\\\[^\s\\]+(?:\\[^\s]+)*", "network-path", |_| {
            "<network-path>".into()
        });
        text = self.replace_regex(
            &text,
            r"\b[A-Za-z]:[\\/](?:[^\\/\r\n\t]+[\\/])*[^\\/\r\n\t]*",
            "local-path",
            |_| "<local-path>".into(),
        );
        for (literal, kind, replacement) in self.literals.clone() {
            text = self.replace_literal(&text, &literal, kind, replacement);
        }
        text
    }

    fn replace_literal(
        &mut self,
        text: &str,
        literal: &str,
        kind: &str,
        replacement: &str,
    ) -> String {
        let pattern = format!("(?i){}", regex::escape(literal));
        let Ok(regex) = Regex::new(&pattern) else {
            return text.to_string();
        };
        let count = regex.find_iter(text).count();
        if count != 0 {
            *self.counts.entry(kind.into()).or_default() += count;
        }
        regex.replace_all(text, replacement).into_owned()
    }

    fn replace_regex(
        &mut self,
        text: &str,
        pattern: &str,
        kind: &str,
        replacement: impl Fn(&regex::Captures<'_>) -> String,
    ) -> String {
        let Ok(regex) = Regex::new(pattern) else {
            return text.to_string();
        };
        let count = regex.find_iter(text).count();
        if count != 0 {
            *self.counts.entry(kind.into()).or_default() += count;
        }
        regex.replace_all(text, replacement).into_owned()
    }
}

#[cfg(test)]
mod tests {
    use tempfile::tempdir;
    use wcleaner_core::{AccountScope, CleanupTarget, Module, OperationPlan, ScanIntensity};
    use wcleaner_storage::{OperationHistoryRecord, OperationItemRecord, OperationState, Store};

    use super::*;

    fn input() -> DiagnosticInput {
        DiagnosticInput {
            export_id: "diag-1".into(),
            generated_epoch_seconds: 100,
            application: DiagnosticApplication {
                name: "wcleaner".into(),
                version: "0.1.0".into(),
                commit: Some("abc123".into()),
            },
            system: DiagnosticSystem {
                os_product: "Windows".into(),
                os_version: "10.0".into(),
                os_build: 20348,
                architecture: "x64".into(),
                machine_name: Some("CONTOSO-PC".into()),
            },
            user_names: vec!["alice".into()],
            sections: vec![DiagnosticSection {
                section_id: "errors".into(),
                title: "Recent errors".into(),
                entries: vec![
                    DiagnosticEntry::Text {
                        label: "path".into(),
                        value: "C:\\Users\\alice\\AppData\\Local\\wcleaner\\log.txt".into(),
                    },
                    DiagnosticEntry::Error {
                        operation_id: Some("op-1".into()),
                        code: "io-error".into(),
                        message: "user alice@example.com on CONTOSO-PC token=secret123 SID S-1-5-21-100-200-300-1001 \\\\server\\share\\alice".into(),
                    },
                ],
            }],
        }
    }

    #[test]
    fn export_redacts_credential_keys_with_prefixes_and_suffixes() {
        let mut input = input();
        input.sections[0].entries.push(DiagnosticEntry::Text {
            label: "cloud".into(),
            value: "AWS_SECRET_ACCESS_KEY=aws-secret-value AZURE_CLIENT_SECRET=azure-secret-value PRIVATE_KEY=private-key-value".into(),
        });
        let prepared = prepare_export(input).unwrap();
        for secret in [
            "aws-secret-value",
            "azure-secret-value",
            "private-key-value",
        ] {
            assert!(!prepared.review_text.contains(secret), "leaked {secret}");
        }
        assert!(
            prepared.review_text.matches("<redacted-secret>").count() >= 4,
            "{}",
            prepared.review_text
        );
    }

    #[test]
    fn export_redacts_sensitive_values_before_review() {
        let prepared = prepare_export(input()).unwrap();
        assert!(!prepared.review_text.contains("alice@example.com"));
        assert!(!prepared.review_text.contains("secret123"));
        assert!(!prepared.review_text.contains("S-1-5-21-100-200-300-1001"));
        assert!(!prepared.review_text.contains("CONTOSO-PC"));
        assert!(!prepared.review_text.contains("C:\\Users\\alice"));
        assert!(prepared.review_text.contains("<email-address>"));
        assert!(prepared.review_text.contains("<redacted-secret>"));
        assert!(prepared.review_text.contains("<security-identifier>"));
        assert!(prepared.review_text.contains("<machine-name>"));
        assert_eq!(
            prepared.export.redaction_counts.get("email-address"),
            Some(&1)
        );
        assert_eq!(prepared.export.redaction_counts.get("credential"), Some(&1));
    }

    #[test]
    fn bearer_tokens_and_forward_slash_paths_do_not_leak() {
        let mut input = input();
        input.sections[0].entries.push(DiagnosticEntry::Text {
            label: "forward-path".into(),
            value: "C:/Users/alice/AppData/Local/wcleaner/log.txt".into(),
        });
        input.sections[0].entries.push(DiagnosticEntry::Error {
            operation_id: Some("op-2".into()),
            code: "network-error".into(),
            message: "authorization: Bearer bearer-secret-xyz token=secret456".into(),
        });
        let prepared = prepare_export(input).unwrap();
        assert!(!prepared.review_text.contains("C:/Users/alice"));
        assert!(!prepared.review_text.contains("bearer-secret-xyz"));
        assert!(!prepared.review_text.contains("secret456"));
        assert!(prepared.review_text.contains("<local-path>"));
        assert_eq!(prepared.export.redaction_counts.get("credential"), Some(&3));
    }

    #[test]
    fn prefixed_credentials_digest_authorization_and_private_keys_do_not_leak() {
        let mut input = input();
        input.sections[0].entries.push(DiagnosticEntry::Text {
            label: "nested-credentials".into(),
            value: concat!(
                "client_secret=oauth-secret access_token=access-secret refresh_token=refresh-secret\n",
                "Authorization: Digest username=\"user\", response=\"digest-secret\", opaque=\"opaque-secret\"\n",
                "-----BEGIN RSA PRIVATE KEY-----\nkey-material\n-----END RSA PRIVATE KEY-----"
            )
            .into(),
        });
        input.sections[0].entries.push(DiagnosticEntry::Text {
            label: "truncated-key".into(),
            value: "-----BEGIN PRIVATE KEY-----\nunterminated-key-material".into(),
        });
        let prepared = prepare_export(input).unwrap();
        for leaked in [
            "oauth-secret",
            "access-secret",
            "refresh-secret",
            "digest-secret",
            "opaque-secret",
            "key-material",
            "unterminated-key-material",
        ] {
            assert!(!prepared.review_text.contains(leaked), "leaked {leaked}");
        }
        assert!(prepared.review_text.contains("<redacted-private-key>"));
        assert!(prepared.review_text.contains("<redacted-secret>"));
        assert_eq!(
            prepared.export.redaction_counts.get("private-key"),
            Some(&2)
        );
    }

    #[test]
    fn escaped_embedded_local_paths_are_not_misclassified_as_network_paths() {
        let mut input = input();
        input.sections[0].entries.push(DiagnosticEntry::Error {
            operation_id: Some("op-escaped".into()),
            code: "io-error".into(),
            message: concat!(
                "operation payload={\"path\":\"c:\\\\users\\\\alice\\\\appdata\\\\local\\\\temp\\\\fail.tmp\"} ",
                "unc=\\\\server\\share\\alice"
            )
            .into(),
        });
        let prepared = prepare_export(input).unwrap();
        assert!(!prepared.review_text.contains("alice"));
        assert!(!prepared.review_text.contains("c:\\\\users"));
        assert!(prepared.review_text.contains("<local-path>"));
        assert!(prepared.review_text.contains("unc=<network-path>"));
        assert!(prepared.export.redaction_counts.contains_key("local-path"));
        assert!(
            prepared
                .export
                .redaction_counts
                .contains_key("network-path")
        );
    }

    #[test]
    fn common_bare_token_formats_do_not_leak() {
        let mut input = input();
        input.sections[0].entries.push(DiagnosticEntry::Text {
            label: "bare-tokens".into(),
            value: concat!(
                "github=ghp_1234567890abcdefghijABCDEFGHIJ ",
                "aws=AKIAABCDEFGHIJKLMNOP ",
                "slack=xoxb-123456789012-abcdefghijkl ",
                "google=AIza1234567890abcdefghijklmnopqrstuvwxy ",
                "openai=sk-1234567890abcdefghijABCDEFGHIJ ",
                "stripe=sk_live_1234567890abcdef ",
                "gitlab=glpat-1234567890abcdefghij ",
                "npm=npm_1234567890abcdefghijklmnopqrstuvwxyz ",
                "jwt=eyJhbGciOiJIUzI1NiJ9.eyJzdWIiOiIxMjM0NTY3ODkwIn0.abcdefghijklmnopqrstuvwxyz"
            )
            .into(),
        });
        let prepared = prepare_export(input).unwrap();
        for leaked in [
            "ghp_1234567890abcdefghijABCDEFGHIJ",
            "AKIAABCDEFGHIJKLMNOP",
            "xoxb-123456789012-abcdefghijkl",
            "AIza1234567890abcdefghijklmnopqrstuvwxy",
            "sk-1234567890abcdefghijABCDEFGHIJ",
            "sk_live_1234567890abcdef",
            "glpat-1234567890abcdefghij",
            "npm_1234567890abcdefghijklmnopqrstuvwxyz",
            "eyJhbGciOiJIUzI1NiJ9.eyJzdWIiOiIxMjM0NTY3ODkwIn0.abcdefghijklmnopqrstuvwxyz",
        ] {
            assert!(!prepared.review_text.contains(leaked), "leaked {leaked}");
        }
        assert!(prepared.review_text.contains("<redacted-token>"));
        assert!(prepared.export.redaction_counts.contains_key("credential"));
    }

    #[test]
    fn approved_export_writes_exact_reviewed_bytes() {
        let directory = tempdir().unwrap();
        let path = directory.path().join("diagnostics.json");
        let prepared = prepare_export(input()).unwrap();
        write_approved_export(&path, &prepared, &prepared.approval()).unwrap();
        assert_eq!(std::fs::read(&path).unwrap(), prepared.canonical_json());

        std::fs::write(&path, b"previous export").unwrap();
        write_approved_export(&path, &prepared, &prepared.approval()).unwrap();
        assert_eq!(std::fs::read(path).unwrap(), prepared.canonical_json());
    }

    fn storage_plan(id: &str) -> OperationPlan {
        OperationPlan {
            id: id.into(),
            module: Module::DesktopUninstall,
            account_scope: AccountScope::CurrentUser,
            scan_intensity: Some(ScanIntensity::Safe),
            targets: vec![CleanupTarget::File {
                path: r"C:\Program Files\Fixture\secret.dll".into(),
            }],
            requested_by_sid: "S-1-5-user".into(),
            created_epoch_seconds: 1,
        }
    }

    #[test]
    fn read_only_store_section_reads_snapshot_without_target_payloads() {
        let directory = tempdir().unwrap();
        let path = directory.path().join("wcleaner.db");
        {
            let mut store = Store::open(&path).unwrap();
            store
                .record_operation(&storage_plan("op-readonly"), OperationState::Running, 20)
                .unwrap();
        }
        let section = operation_history_section_from_store(&path, 10).unwrap();
        let json = serde_json::to_string(&section).unwrap();
        assert!(json.contains("op-readonly"));
        assert!(json.contains("unfinished-operation-count"));
        assert!(json.contains("\"value\":\"1\""));
        assert!(json.contains("items=1 completed=0 failed=0"));
        assert!(!json.contains("secret.dll"));
        assert!(!json.contains("Program Files"));
        assert!(!json.contains("S-1-5-user"));
    }

    #[test]
    fn read_only_store_section_never_creates_missing_database() {
        let directory = tempdir().unwrap();
        let missing = directory.path().join("missing.db");
        assert!(operation_history_section_from_store(&missing, 10).is_err());
        assert!(!missing.exists());
    }

    #[test]
    fn operation_history_section_summarizes_without_target_payloads() {
        let records = vec![OperationHistoryRecord {
            operation_id: "op-1".into(),
            module: "leftovers".into(),
            account_scope: "user".into(),
            state: "failed".into(),
            created_epoch_seconds: 10,
            updated_epoch_seconds: 20,
            items: vec![
                OperationItemRecord {
                    item_key: "0123456789abcdef9999".into(),
                    state: "completed".into(),
                    target_json: r#"{"path":"C:\\Users\\alice\\secret.txt"}"#.into(),
                    payload_json: r#"{"token":"secret123"}"#.into(),
                    updated_epoch_seconds: 15,
                },
                OperationItemRecord {
                    item_key: "fedcba98765432109999".into(),
                    state: "failed".into(),
                    target_json: r#"{"path":"C:\\Users\\alice\\secret2.txt"}"#.into(),
                    payload_json:
                        r#"{"password":"secret456","error":"delete failed because file is locked"}"#
                            .into(),
                    updated_epoch_seconds: 18,
                },
                OperationItemRecord {
                    item_key: "aaaaaaaabbbbccccdddd".into(),
                    state: "interrupted".into(),
                    target_json: r#"{"path":"C:\\Users\\alice\\secret3.txt"}"#.into(),
                    payload_json: r#"{"reason":"cancelled before next target"}"#.into(),
                    updated_epoch_seconds: 19,
                },
            ],
        }];
        let section = operation_history_section(&records);
        assert_eq!(section.section_id, OPERATION_HISTORY_SECTION_ID);
        let json = serde_json::to_string(&section).unwrap();
        assert!(json.contains("items=3 completed=1 failed=1 interrupted=1"));
        assert!(json.contains("delete failed because file is locked"));
        assert!(json.contains("cancelled before next target"));
        assert!(json.contains("fedcba987654"));
        assert!(!json.contains("fedcba9876543210"));
        assert!(!json.contains("secret.txt"));
        assert!(!json.contains("secret2.txt"));
        assert!(!json.contains("secret123"));
        assert!(!json.contains("secret456"));
        assert!(!json.contains("alice"));
    }

    #[test]
    fn payload_details_are_bounded_and_ignore_malformed_payloads() {
        assert_eq!(item_payload_detail("not-json"), None);
        assert_eq!(item_payload_detail(r#"{"token":"secret"}"#), None);
        let detail =
            item_payload_detail(r#"{"error":"line1\nline2\tend","reason":"cancelled"}"#).unwrap();
        assert!(detail.contains("error=line1 line2 end"));
        assert!(detail.contains("reason=cancelled"));
        let long = item_payload_detail(&format!("{{\"error\":\"{}\"}}", "x".repeat(300))).unwrap();
        assert!(long.contains("..."));
        assert!(long.len() < 200);
    }

    #[test]
    fn mismatched_approval_is_rejected() {
        let directory = tempdir().unwrap();
        let path = directory.path().join("diagnostics.json");
        let first = prepare_export(input()).unwrap();
        let mut second_input = input();
        second_input.export_id = "diag-2".into();
        let second = prepare_export(second_input).unwrap();
        assert!(matches!(
            write_approved_export(&path, &first, &second.approval()),
            Err(DiagnosticError::ApprovalMismatch)
        ));
        assert!(!path.exists());
    }
}
