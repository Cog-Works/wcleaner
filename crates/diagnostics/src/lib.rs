use std::borrow::Cow;
use std::collections::BTreeMap;
use std::sync::LazyLock;
use std::{
    io::{self, IsTerminal as _, Write},
    path::Path,
};

use regex::Regex;
use serde::{Deserialize, Serialize};
use serde_json::Value;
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

#[derive(Clone, Debug, Eq, PartialEq)]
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
    #[error("diagnostic export destination already exists; choose a new filename")]
    DestinationExists,
    #[error("an interactive terminal is required to confirm this export; nothing was written")]
    InteractiveReviewRequired,
    #[error(transparent)]
    Json(#[from] serde_json::Error),
    #[error(transparent)]
    Io(#[from] std::io::Error),
    #[error(transparent)]
    Storage(#[from] wcleaner_storage::StorageError),
}

struct WindowsSystemDetection {
    os_product: Option<String>,
    os_version: Option<String>,
    os_build: Option<u32>,
    architecture: Option<String>,
}

fn non_empty_env(name: &str) -> Option<String> {
    std::env::var(name)
        .ok()
        .filter(|value| !value.trim().is_empty())
}

#[cfg(windows)]
fn detect_windows_system() -> Option<WindowsSystemDetection> {
    let platform = wcleaner_windows::windows_tools_host_platform();
    Some(WindowsSystemDetection {
        os_product: platform.product_name,
        os_version: match (
            platform.major_version,
            platform.minor_version,
            platform.build_number,
        ) {
            (Some(major), Some(minor), Some(build)) => Some(format!("{major}.{minor}.{build}")),
            _ => None,
        },
        os_build: platform.build_number,
        architecture: Some(platform.architecture),
    })
}

#[cfg(not(windows))]
fn detect_windows_system() -> Option<WindowsSystemDetection> {
    None
}

pub fn configured_user_names() -> Vec<String> {
    let mut names = Vec::new();
    for variable in ["USERNAME", "USER"] {
        if let Some(name) = non_empty_env(variable)
            && !names.contains(&name)
        {
            names.push(name);
        }
    }
    if let Some(profile) = non_empty_env("USERPROFILE") {
        let normalized = profile.replace('/', "\\");
        if let Some(name) = normalized
            .trim_end_matches('\\')
            .rsplit('\\')
            .next()
            .map(str::to_string)
            && !name.trim().is_empty()
            && !names.contains(&name)
        {
            names.push(name);
        }
    }
    names
}

pub fn local_system_identity() -> DiagnosticSystem {
    let detected = detect_windows_system();
    DiagnosticSystem {
        os_product: detected
            .as_ref()
            .and_then(|system| system.os_product.clone())
            .or_else(|| non_empty_env("OS"))
            .unwrap_or_else(|| "unknown".into()),
        os_version: detected
            .as_ref()
            .and_then(|system| system.os_version.clone())
            .unwrap_or_else(|| "unknown".into()),
        os_build: detected
            .as_ref()
            .and_then(|system| system.os_build)
            .unwrap_or(0),
        architecture: detected
            .as_ref()
            .and_then(|system| system.architecture.clone())
            .unwrap_or_else(|| std::env::consts::ARCH.to_string()),
        machine_name: non_empty_env("COMPUTERNAME").or_else(|| non_empty_env("HOSTNAME")),
    }
}

pub fn prepare_export(input: DiagnosticInput) -> Result<PreparedDiagnosticExport, DiagnosticError> {
    validate_input(&input)?;
    let mut redactor = Redactor::new(&input)?;
    let machine_name = if input
        .system
        .machine_name
        .as_ref()
        .is_some_and(|name| !name.trim().is_empty())
    {
        record_count(&mut redactor.counts, "machine-name", 1);
        Some("<machine-name>".to_string())
    } else {
        None
    };
    let mut export = DiagnosticExport {
        schema_version: DIAGNOSTIC_SCHEMA_VERSION,
        export_id: input.export_id.clone(),
        generated_epoch_seconds: input.generated_epoch_seconds,
        application: DiagnosticApplication {
            name: redactor.redact(&input.application.name),
            version: redactor.redact(&input.application.version),
            commit: input
                .application
                .commit
                .as_deref()
                .map(|commit| redactor.redact(commit)),
        },
        system: DiagnosticSystem {
            os_product: redactor.redact(&input.system.os_product),
            os_version: redactor.redact(&input.system.os_version),
            os_build: input.system.os_build,
            architecture: redactor.redact(&input.system.architecture),
            machine_name,
        },
        sections: input
            .sections
            .iter()
            .map(|section| redactor.redact_section(section))
            .collect(),
        redaction_counts: BTreeMap::new(),
    };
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
    if path.file_name().is_none() {
        return Err(DiagnosticError::InvalidInput(
            "a new export filename is required".into(),
        ));
    }
    match path.symlink_metadata() {
        Ok(_) => return Err(DiagnosticError::DestinationExists),
        Err(error) if error.kind() == io::ErrorKind::NotFound => {}
        Err(error) => return Err(error.into()),
    }
    let parent = path
        .parent()
        .filter(|p| !p.as_os_str().is_empty())
        .unwrap_or_else(|| Path::new("."));
    std::fs::create_dir_all(parent)?;
    let mut temporary = tempfile::Builder::new()
        .prefix(".wcleaner-diagnostics-")
        .suffix(".tmp")
        .rand_bytes(18)
        .make_in(parent, |path| {
            let mut options = std::fs::OpenOptions::new();
            options.write(true).create_new(true);
            #[cfg(unix)]
            {
                use std::os::unix::fs::OpenOptionsExt as _;
                options.mode(0o600);
            }
            #[cfg(windows)]
            {
                use std::os::windows::fs::OpenOptionsExt as _;
                use windows_sys::Win32::Storage::FileSystem::FILE_FLAG_WRITE_THROUGH;
                options.custom_flags(FILE_FLAG_WRITE_THROUGH);
            }
            options.open(path)
        })?;
    temporary.write_all(&prepared.canonical_json)?;
    temporary.as_file().sync_all()?;
    persist_new_export(temporary, path).map_err(|error| match error.kind() {
        io::ErrorKind::AlreadyExists => DiagnosticError::DestinationExists,
        _ => error.into(),
    })?;
    sync_parent_directory(parent)?;
    Ok(())
}

fn sync_parent_directory(parent: &Path) -> io::Result<()> {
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
fn persist_new_export(temporary: tempfile::NamedTempFile, path: &Path) -> io::Result<()> {
    use std::os::windows::ffi::OsStrExt as _;
    use windows_sys::Win32::Storage::FileSystem::{MOVEFILE_WRITE_THROUGH, MoveFileExW};
    let mut temporary = temporary.into_temp_path();
    fn wide(path: &Path) -> io::Result<Vec<u16>> {
        let mut units = path.as_os_str().encode_wide().collect::<Vec<_>>();
        if units.contains(&0) {
            return Err(io::Error::new(
                io::ErrorKind::InvalidInput,
                "NUL in export path",
            ));
        }
        units.push(0);
        Ok(units)
    }
    let source = wide(&temporary)?;
    let destination = wide(path)?;
    // SAFETY: both pointers reference null-terminated buffers live for the
    // call. Without REPLACE_EXISTING, a concurrently created destination survives.
    if unsafe {
        MoveFileExW(
            source.as_ptr(),
            destination.as_ptr(),
            MOVEFILE_WRITE_THROUGH,
        )
    } == 0
    {
        Err(io::Error::last_os_error())
    } else {
        temporary.disable_cleanup(true);
        Ok(())
    }
}

#[cfg(not(windows))]
fn persist_new_export(temporary: tempfile::NamedTempFile, path: &Path) -> io::Result<()> {
    temporary
        .persist_noclobber(path)
        .map(drop)
        .map_err(|e| e.error)
}

/// Use an identical bounded read-only history snapshot in both product surfaces.
pub fn support_sections(
    default_history: &Path,
    requested_history: Option<&Path>,
) -> Result<Vec<DiagnosticSection>, DiagnosticError> {
    let history = requested_history.unwrap_or(default_history);
    let mut notice = DiagnosticSection {
        section_id: "export-notice".into(),
        title: "Export notice".into(),
        entries: vec![DiagnosticEntry::Text {
            label: "boundary".into(),
            value: "local review export only; no automatic upload or telemetry".into(),
        }],
    };
    if requested_history.is_none() && !history.try_exists()? {
        notice.entries.push(DiagnosticEntry::Text {
            label: "history-unavailable".into(),
            value: "No default history database found; this preview contains no operations.".into(),
        });
        return Ok(vec![notice]);
    }
    Ok(vec![
        notice,
        operation_history_section_from_store(history, 100)?,
    ])
}

/// Confirm only after showing the exact snapshot that will be written.
pub fn review_in_terminal(
    prepared: &PreparedDiagnosticExport,
    output: &Path,
) -> Result<Option<ReviewApproval>, DiagnosticError> {
    let stdin = io::stdin();
    let stdout = io::stdout();
    let stderr = io::stderr();
    if !stdin.is_terminal() || !stdout.is_terminal() || !stderr.is_terminal() {
        return Err(DiagnosticError::InteractiveReviewRequired);
    }
    Ok(review_with_io(
        prepared,
        output,
        stdout.lock(),
        stderr.lock(),
        stdin.lock(),
    )?)
}

fn review_with_io(
    prepared: &PreparedDiagnosticExport,
    output: &Path,
    mut preview: impl Write,
    mut prompt: impl Write,
    mut input: impl io::BufRead,
) -> io::Result<Option<ReviewApproval>> {
    writeln!(preview, "{}", prepared.review_text)?;
    preview.flush()?;
    writeln!(
        prompt,
        "Type EXPORT to write exactly this preview to {}. Anything else cancels without writing.",
        output.display()
    )?;
    prompt.flush()?;
    let mut response = String::new();
    io::BufRead::read_line(&mut io::Read::take(&mut input, 16), &mut response)?;
    Ok(matches!(response.as_str(), "EXPORT\n" | "EXPORT\r\n").then(|| prepared.approval()))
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
    let mut normalized_len = 0usize;
    let mut pending_space = false;
    for character in value.chars() {
        if character.is_control() || character.is_whitespace() {
            pending_space = !normalized.is_empty();
        } else {
            if pending_space {
                normalized.push(' ');
                normalized_len += 1;
                pending_space = false;
            }
            normalized.push(character);
            normalized_len += 1;
        }
        if normalized_len >= 180 {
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
    const DIGITS: &[u8; 16] = b"0123456789abcdef";
    let digest = Sha256::digest(bytes);
    let mut encoded = String::with_capacity(digest.len() * 2);
    for byte in digest {
        encoded.push(DIGITS[(byte >> 4) as usize] as char);
        encoded.push(DIGITS[(byte & 0x0f) as usize] as char);
    }
    encoded
}

struct RegexRule {
    regex: Regex,
    kind: &'static str,
    replace: fn(&regex::Captures<'_>) -> String,
}

fn fixed_redaction_rules() -> &'static [RegexRule] {
    static RULES: LazyLock<Vec<RegexRule>> = LazyLock::new(|| {
        let rule = |pattern: &str,
                    kind: &'static str,
                    replace: fn(&regex::Captures<'_>) -> String| RegexRule {
            regex: Regex::new(pattern).expect("fixed diagnostic redaction pattern is valid"),
            kind,
            replace,
        };
        vec![
            rule(
                r"(?s)-----BEGIN [A-Z0-9 ]*PRIVATE KEY-----.*?-----END [A-Z0-9 ]*PRIVATE KEY-----",
                "private-key",
                |_| "<redacted-private-key>".into(),
            ),
            rule(
                r"(?s)-----BEGIN [A-Z0-9 ]*PRIVATE KEY-----.*",
                "private-key",
                |_| "<redacted-private-key>".into(),
            ),
            rule(
                r"(?i)\b(authorization)(\s*[:=]\s*)digest\s+[^\r\n]+",
                "credential",
                |captures| format!("{}{}<redacted-secret>", &captures[1], &captures[2]),
            ),
            rule(
                r"(?i)\b(authorization)(\s*[:=]\s*)(?:(bearer|basic|digest)\s+)?([^\s;,&]+)",
                "credential",
                |captures| format!("{}{}<redacted-secret>", &captures[1], &captures[2]),
            ),
            rule(
                r"(?i)\b([a-z0-9_-]*(?:password|passphrase|tokens?|secrets?|credentials?|api[-_ ]?key|private[-_ ]?key)[a-z0-9_-]*)(\s*[:=]\s*)([^\s;,&]+)",
                "credential",
                |captures| format!("{}{}<redacted-secret>", &captures[1], &captures[2]),
            ),
            rule(
                r"\b(?:gh[pousr]_[A-Za-z0-9_]{20,}|github_pat_[A-Za-z0-9_]{20,}|(?:AKIA|ASIA)[A-Z0-9]{16}|xox[baprs]-[A-Za-z0-9-]{10,}|AIza[0-9A-Za-z_-]{35}|sk-[A-Za-z0-9_-]{20,}|sk_live_[A-Za-z0-9]{16,}|glpat-[A-Za-z0-9_-]{20,}|npm_[A-Za-z0-9]{36}|eyJ[A-Za-z0-9_-]{10,}\.[A-Za-z0-9_-]{10,}\.[A-Za-z0-9_-]{10,})\b",
                "credential",
                |_| "<redacted-token>".into(),
            ),
            rule(
                r"(?i)\b[A-Z0-9._%+-]+@[A-Z0-9.-]+\.[A-Z]{2,}\b",
                "email-address",
                |_| "<email-address>".into(),
            ),
            rule(r"\bS-\d+-\d+(?:-\d+)+\b", "security-identifier", |_| {
                "<security-identifier>".into()
            }),
            rule(
                r#"\b[A-Za-z]:\\\\(?:[^\\/\r\n\t"{},]+\\\\)*[^\\/\r\n\t"{},]*"#,
                "local-path",
                |_| "<local-path>".into(),
            ),
            rule(r"\\\\[^\s\\]+(?:\\[^\s]+)*", "network-path", |_| {
                "<network-path>".into()
            }),
            rule(
                r"\b[A-Za-z]:[\\/](?:[^\\/\r\n\t]+[\\/])*[^\\/\r\n\t]*",
                "local-path",
                |_| "<local-path>".into(),
            ),
        ]
    });
    &RULES
}

#[derive(Clone, Copy)]
struct LiteralBoundary {
    before: bool,
    after: bool,
}

struct LiteralRule {
    regex: Regex,
    kind: &'static str,
    replacement: &'static str,
    boundary: LiteralBoundary,
}

impl LiteralRule {
    fn compile(
        literal: &str,
        kind: &'static str,
        replacement: &'static str,
        boundary: LiteralBoundary,
    ) -> Result<Option<Self>, DiagnosticError> {
        if literal.trim().is_empty() {
            return Ok(None);
        }
        let pattern = format!("(?i){}", regex::escape(literal));
        let regex = Regex::new(&pattern).map_err(|_| {
            DiagnosticError::InvalidInput(
                "diagnostic redaction pattern could not be compiled".into(),
            )
        })?;
        Ok(Some(Self {
            regex,
            kind,
            replacement,
            boundary,
        }))
    }
}

fn identifier_boundary(literal: &str) -> LiteralBoundary {
    let short = literal.trim().chars().count() < 3;
    LiteralBoundary {
        before: short,
        after: short,
    }
}

const PATH_LITERAL_BOUNDARY: LiteralBoundary = LiteralBoundary {
    before: true,
    after: true,
};

fn is_identifier_char(character: char) -> bool {
    character.is_alphanumeric() || character == '_'
}

fn literal_boundary_matches(
    text: &str,
    start: usize,
    end: usize,
    boundary: LiteralBoundary,
) -> bool {
    if boundary.before
        && text[..start]
            .chars()
            .next_back()
            .is_some_and(is_identifier_char)
    {
        return false;
    }
    if boundary.after && text[end..].chars().next().is_some_and(is_identifier_char) {
        return false;
    }
    true
}

fn record_count(counts: &mut BTreeMap<String, usize>, kind: &str, count: usize) {
    if count == 0 {
        return;
    }
    if let Some(existing) = counts.get_mut(kind) {
        *existing += count;
    } else {
        counts.insert(kind.to_string(), count);
    }
}

fn apply_regex_rule(
    counts: &mut BTreeMap<String, usize>,
    text: &str,
    rule: &RegexRule,
) -> Option<String> {
    let mut count = 0usize;
    let replace = rule.replace;
    let replaced = rule
        .regex
        .replace_all(text, |captures: &regex::Captures<'_>| {
            count += 1;
            replace(captures)
        });
    if count == 0 {
        return None;
    }
    record_count(counts, rule.kind, count);
    Some(replaced.into_owned())
}

fn apply_literal_rule(
    counts: &mut BTreeMap<String, usize>,
    text: &str,
    rule: &LiteralRule,
) -> Option<String> {
    let mut output: Option<String> = None;
    let mut last_end = 0usize;
    let mut count = 0usize;
    for matched in rule.regex.find_iter(text) {
        if !literal_boundary_matches(text, matched.start(), matched.end(), rule.boundary) {
            continue;
        }
        let out = output.get_or_insert_with(String::new);
        out.push_str(&text[last_end..matched.start()]);
        out.push_str(rule.replacement);
        last_end = matched.end();
        count += 1;
    }
    let mut out = output?;
    out.push_str(&text[last_end..]);
    record_count(counts, rule.kind, count);
    Some(out)
}

struct Redactor {
    literals: Vec<LiteralRule>,
    counts: BTreeMap<String, usize>,
}

impl Redactor {
    fn new(input: &DiagnosticInput) -> Result<Self, DiagnosticError> {
        let mut literals = Vec::new();
        if let Some(machine_name) = input.system.machine_name.as_deref()
            && let Some(rule) = LiteralRule::compile(
                machine_name,
                "machine-name",
                "<machine-name>",
                identifier_boundary(machine_name),
            )?
        {
            literals.push(rule);
        }
        for user_name in &input.user_names {
            if user_name.trim().is_empty() {
                continue;
            }
            if let Some(rule) = LiteralRule::compile(
                user_name,
                "user-name",
                "<user-name>",
                identifier_boundary(user_name),
            )? {
                literals.push(rule);
            }
            let profile = format!("C:\\Users\\{user_name}");
            if let Some(rule) = LiteralRule::compile(
                &profile,
                "user-profile-path",
                "<user-profile>",
                PATH_LITERAL_BOUNDARY,
            )? {
                literals.push(rule);
            }
        }
        Ok(Self {
            literals,
            counts: BTreeMap::new(),
        })
    }

    fn redact(&mut self, input: &str) -> String {
        let mut text = Cow::Borrowed(input);
        for rule in fixed_redaction_rules() {
            if let Some(next) = apply_regex_rule(&mut self.counts, &text, rule) {
                text = Cow::Owned(next);
            }
        }
        for rule in &self.literals {
            if let Some(next) = apply_literal_rule(&mut self.counts, &text, rule) {
                text = Cow::Owned(next);
            }
        }
        text.into_owned()
    }

    fn redact_section(&mut self, section: &DiagnosticSection) -> DiagnosticSection {
        DiagnosticSection {
            section_id: section.section_id.clone(),
            title: self.redact(&section.title),
            entries: section
                .entries
                .iter()
                .map(|entry| match entry {
                    DiagnosticEntry::Text { label, value } => DiagnosticEntry::Text {
                        label: label.clone(),
                        value: self.redact(value),
                    },
                    DiagnosticEntry::Operation {
                        operation_id,
                        status,
                        summary,
                    } => DiagnosticEntry::Operation {
                        operation_id: operation_id.clone(),
                        status: status.clone(),
                        summary: self.redact(summary),
                    },
                    DiagnosticEntry::Error {
                        operation_id,
                        code,
                        message,
                    } => DiagnosticEntry::Error {
                        operation_id: operation_id.clone(),
                        code: code.clone(),
                        message: self.redact(message),
                    },
                })
                .collect(),
        }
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

        assert_eq!(std::fs::read_dir(directory.path()).unwrap().count(), 1);
    }

    #[test]
    fn cannot_overwrite_existing_history_or_export() {
        let directory = tempdir().unwrap();
        let history = directory.path().join("history.db");
        drop(Store::open(&history).unwrap());
        let export = directory.path().join("prior.json");
        std::fs::write(&export, b"prior bytes").unwrap();
        let prepared = prepare_export(input()).unwrap();
        for path in [&history, &export] {
            let original = std::fs::read(path).unwrap();
            assert!(matches!(
                write_approved_export(path, &prepared, &prepared.approval()),
                Err(DiagnosticError::DestinationExists)
            ));
            assert_eq!(std::fs::read(path).unwrap(), original);
        }
        assert_eq!(std::fs::read_dir(directory.path()).unwrap().count(), 2);
    }

    #[test]
    fn racing_publications_leave_one_exact_export_and_no_temporary() {
        let directory = tempdir().unwrap();
        let path = directory.path().join("diagnostics.json");
        let first = prepare_export(input()).unwrap();
        let mut next = input();
        next.export_id = "second".into();
        let next = prepare_export(next).unwrap();
        let barrier = std::sync::Barrier::new(2);
        let (one, two) = std::thread::scope(|scope| {
            let one = scope.spawn(|| {
                barrier.wait();
                write_approved_export(&path, &first, &first.approval())
            });
            let two = scope.spawn(|| {
                barrier.wait();
                write_approved_export(&path, &next, &next.approval())
            });
            (one.join().unwrap(), two.join().unwrap())
        });
        let reviewed = match (one, two) {
            (Ok(()), Err(DiagnosticError::DestinationExists)) => first,
            (Err(DiagnosticError::DestinationExists), Ok(())) => next,
            outcomes => panic!("exactly one should publish: {outcomes:?}"),
        };
        assert_eq!(std::fs::read(&path).unwrap(), reviewed.canonical_json());
        assert_eq!(std::fs::read_dir(directory.path()).unwrap().count(), 1);
    }

    #[test]
    fn supports_failed_operation_from_default_history_without_creating_a_missing_db() {
        let directory = tempdir().unwrap();
        let history = directory.path().join("history.db");
        assert!(
            serde_json::to_string(&support_sections(&history, None).unwrap())
                .unwrap()
                .contains("history-unavailable")
        );
        assert!(support_sections(&history, Some(&history)).is_err());
        assert!(!history.exists());
        let plan = storage_plan("test-operation");
        {
            let mut store = Store::open(&history).unwrap();
            store
                .record_operation(&plan, OperationState::Failed, 20)
                .unwrap();
            store.record_item_checkpoint("test-operation", &plan.targets[0],
                wcleaner_storage::OperationItemState::Failed,
                &serde_json::json!({"error":"Access denied in C:\\Users\\alice\\fixture.dat","token":"private-token"}), 21).unwrap();
        }
        let original = std::fs::read(&history).unwrap();
        let mut fixture = input();
        fixture.sections = support_sections(&history, None).unwrap();
        let reviewed = prepare_export(fixture).unwrap();
        for good in [
            "test-operation",
            "Access denied",
            "operation-item-failed",
            "<local-path>",
        ] {
            assert!(reviewed.review_text.contains(good), "{good}");
        }
        for secret in ["private-token", "fixture.dat", "secret.dll", "alice"] {
            assert!(!reviewed.review_text.contains(secret), "{secret}");
        }
        assert_eq!(std::fs::read(&history).unwrap(), original);
    }

    #[test]
    fn terminal_review_rejects_eof_decline_and_unterminated_approval() {
        let snapshot = prepare_export(input()).unwrap();
        for no in ["", "NO\n", "EXPORT", "EXPORT EXTRA\n"] {
            let mut preview = Vec::new();
            assert!(
                review_with_io(
                    &snapshot,
                    Path::new("unused.json"),
                    &mut preview,
                    Vec::new(),
                    no.as_bytes()
                )
                .unwrap()
                .is_none()
            );
            assert!(
                preview
                    .strip_suffix(b"\n")
                    .unwrap()
                    .ends_with(snapshot.canonical_json())
            );
        }
        assert_eq!(
            review_with_io(
                &snapshot,
                Path::new("unused.json"),
                Vec::new(),
                Vec::new(),
                &b"EXPORT\r\n"[..]
            )
            .unwrap(),
            Some(snapshot.approval()),
        );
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

    #[test]
    fn short_host_and_user_names_are_redacted_without_corrupting_schema() {
        let mut fixture = input();
        fixture.system.machine_name = Some("on".into());
        fixture.user_names = vec!["q".into()];
        fixture.sections = vec![DiagnosticSection {
            section_id: "errors".into(),
            title: "Recent errors".into(),
            entries: vec![
                DiagnosticEntry::Text {
                    label: "note".into(),
                    value: "operation on host for user q; about x64".into(),
                },
                DiagnosticEntry::Error {
                    operation_id: Some("op-short".into()),
                    code: "io-error".into(),
                    message: "user q failed on ON\nsecond line token=secret123".into(),
                },
            ],
        }];
        let prepared = prepare_export(fixture).unwrap();
        let value: Value = serde_json::from_slice(prepared.canonical_json()).unwrap();
        assert_eq!(
            value["schema_version"],
            serde_json::json!(DIAGNOSTIC_SCHEMA_VERSION)
        );
        assert_eq!(
            value["system"]["machine_name"],
            serde_json::json!("<machine-name>")
        );
        assert_eq!(
            value["sections"][0]["entries"][0]["kind"],
            serde_json::json!("text")
        );
        assert_eq!(
            value["sections"][0]["entries"][1]["kind"],
            serde_json::json!("error")
        );
        assert_eq!(
            value["sections"][0]["entries"][1]["code"],
            serde_json::json!("io-error")
        );
        let review = &prepared.review_text;
        assert!(review.contains("operation <machine-name> host for user <user-name>; about x64"));
        assert!(review.contains("user <user-name> failed <machine-name> <machine-name>"));
        assert!(review.contains("second line"));
        for secret in ["secret123", "host for user q", "failed on ON"] {
            assert!(!review.contains(secret), "leaked {secret}");
        }
        assert_eq!(
            prepared.export.redaction_counts.get("machine-name"),
            Some(&4)
        );
        assert_eq!(prepared.export.redaction_counts.get("user-name"), Some(&2));
    }

    #[test]
    fn schema_words_as_identifiers_do_not_redact_keys_or_enum_tags() {
        let mut fixture = input();
        fixture.system.machine_name = Some("kind".into());
        fixture.user_names = vec![
            "text".into(),
            "value".into(),
            "sections".into(),
            "title".into(),
            "schema_version".into(),
        ];
        fixture.sections = vec![DiagnosticSection {
            section_id: "schema_version".into(),
            title: "title value".into(),
            entries: vec![
                DiagnosticEntry::Text {
                    label: "value".into(),
                    value: "kind text sections schema_version".into(),
                },
                DiagnosticEntry::Error {
                    operation_id: Some("op-2".into()),
                    code: "value".into(),
                    message: "title schema_version".into(),
                },
            ],
        }];
        let prepared = prepare_export(fixture).unwrap();
        let value: Value = serde_json::from_slice(prepared.canonical_json()).unwrap();
        assert_eq!(
            value["schema_version"],
            serde_json::json!(DIAGNOSTIC_SCHEMA_VERSION)
        );
        assert_eq!(
            value["sections"][0]["section_id"],
            serde_json::json!("schema_version")
        );
        assert_eq!(
            value["sections"][0]["title"],
            serde_json::json!("<user-name> <user-name>")
        );
        assert_eq!(
            value["sections"][0]["entries"][0]["kind"],
            serde_json::json!("text")
        );
        assert_eq!(
            value["sections"][0]["entries"][0]["label"],
            serde_json::json!("value")
        );
        assert_eq!(
            value["sections"][0]["entries"][0]["value"],
            serde_json::json!("<machine-name> <user-name> <user-name> <user-name>")
        );
        assert_eq!(
            value["sections"][0]["entries"][1]["kind"],
            serde_json::json!("error")
        );
        assert_eq!(
            value["sections"][0]["entries"][1]["code"],
            serde_json::json!("value")
        );
        assert_eq!(
            value["sections"][0]["entries"][1]["operation_id"],
            serde_json::json!("op-2")
        );
        assert_eq!(
            value["sections"][0]["entries"][1]["message"],
            serde_json::json!("<user-name> <user-name>")
        );
        assert!(
            prepared
                .review_text
                .ends_with(std::str::from_utf8(prepared.canonical_json()).unwrap())
        );
    }

    #[test]
    fn redaction_counts_are_recorded_once_per_match() {
        let mut fixture = input();
        fixture.system.machine_name = Some("ab".into());
        fixture.user_names = vec!["al".into()];
        fixture.sections = vec![DiagnosticSection {
            section_id: "counts".into(),
            title: "Counts".into(),
            entries: vec![DiagnosticEntry::Error {
                operation_id: None,
                code: "io-error".into(),
                message:
                    "al@example.com and AL@EXAMPLE.COM on ab/AB user al and AL token=one token=two\nC:\\Users\\Al\\file.txt"
                        .into(),
            }],
        }];
        let prepared = prepare_export(fixture).unwrap();
        assert!(serde_json::from_slice::<Value>(prepared.canonical_json()).is_ok());
        assert_eq!(
            prepared.export.redaction_counts.get("email-address"),
            Some(&2)
        );
        assert_eq!(prepared.export.redaction_counts.get("credential"), Some(&2));
        assert_eq!(
            prepared.export.redaction_counts.get("machine-name"),
            Some(&3)
        );
        assert_eq!(prepared.export.redaction_counts.get("user-name"), Some(&2));
        assert!(
            prepared
                .review_text
                .contains("user <user-name> and <user-name>")
        );
        for leaked in [
            "al@example.com",
            "AL@EXAMPLE.COM",
            "token=one",
            "token=two",
            "file.txt",
            "ab/AB",
        ] {
            assert!(!prepared.review_text.contains(leaked), "leaked {leaked}");
        }
    }
}
