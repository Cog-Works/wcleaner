use std::collections::BTreeMap;
use std::path::Path;

use regex::Regex;
use serde::{Deserialize, Serialize};
use serde_json::{Map, Value};
use sha2::{Digest, Sha256};
use thiserror::Error;

pub const DIAGNOSTIC_SCHEMA_VERSION: u32 = 1;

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
    std::fs::write(&temporary, &prepared.canonical_json)?;
    if path.exists() {
        std::fs::remove_file(path)?;
    }
    std::fs::rename(&temporary, path)?;
    Ok(())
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
            r"(?i)\b(password|passphrase|token|secret|api[-_ ]?key|authorization)(\s*[:=]\s*)([^\s;,&]+)",
            "credential",
            |captures| format!("{}{}<redacted-secret>", &captures[1], &captures[2]),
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
        text = self.replace_regex(&text, r"\\\\[^\s\\]+(?:\\[^\s]+)*", "network-path", |_| {
            "<network-path>".into()
        });
        text = self.replace_regex(
            &text,
            r"\b[A-Za-z]:\\(?:[^\\\r\n\t]+\\)*[^\\\r\n\t]*",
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
    fn approved_export_writes_exact_reviewed_bytes() {
        let directory = tempdir().unwrap();
        let path = directory.path().join("diagnostics.json");
        let prepared = prepare_export(input()).unwrap();
        write_approved_export(&path, &prepared, &prepared.approval()).unwrap();
        assert_eq!(std::fs::read(path).unwrap(), prepared.canonical_json());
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
