use std::collections::{BTreeMap, BTreeSet};

use serde::{Deserialize, Serialize};
use thiserror::Error;
use wcleaner_core::{Confidence, RegistryView, stable_hex_digest};

pub const TRACE_SCHEMA_VERSION: u32 = 1;

#[derive(Clone, Debug, Eq, PartialEq, Serialize, Deserialize)]
pub enum TraceArchitecture {
    X86,
    X64,
    Arm64,
}

#[derive(Clone, Debug, Eq, PartialEq, Serialize, Deserialize)]
pub struct TraceOs {
    pub product: String,
    pub version: String,
    pub build: u32,
}

#[derive(Clone, Debug, Eq, PartialEq, Serialize, Deserialize)]
pub enum CaptureCompleteness {
    Complete,
    Truncated,
    DroppedEvents,
    Cancelled,
}

#[derive(Clone, Debug, Eq, PartialEq, Serialize, Deserialize)]
pub enum TracePathScope {
    ProgramFiles,
    ProgramFilesX86,
    ProgramData,
    UserProfile,
    UserAppData,
    UserLocalAppData,
    Windows,
    System,
    Other,
    Unmapped,
}

#[derive(Clone, Debug, Eq, PartialEq, Serialize, Deserialize)]
pub struct PathScopeMapping {
    pub placeholder: String,
    pub root: String,
    pub scope: TracePathScope,
}

#[derive(Clone, Debug, Eq, PartialEq, Serialize, Deserialize)]
pub enum TraceTarget {
    File {
        path: String,
        is_dir: bool,
    },
    RegistryKey {
        key_path: String,
        view: RegistryView,
    },
    RegistryValue {
        key_path: String,
        value_name: String,
        view: RegistryView,
    },
}

#[derive(Clone, Debug, Eq, PartialEq, Serialize, Deserialize)]
pub enum TraceOperation {
    Create,
    Modify,
    Delete,
    Rename { to: TraceTarget },
}

#[derive(Clone, Debug, Eq, PartialEq, Serialize, Deserialize)]
pub enum TraceBeforeState {
    Absent,
    File {
        len_bytes: u64,
        sha256: String,
        readonly: bool,
        is_dir: bool,
    },
    RegistryKey,
    RegistryValue {
        data_type: String,
        sha256: String,
    },
}

#[derive(Clone, Debug, Eq, PartialEq, Serialize, Deserialize)]
pub struct TraceRecord {
    pub sequence: u64,
    pub operation: TraceOperation,
    pub target: TraceTarget,
    pub before_state: Option<TraceBeforeState>,
    pub ownership_confidence: Confidence,
    pub shared_resource: bool,
    pub complete: bool,
    pub metadata: BTreeMap<String, String>,
}

#[derive(Clone, Debug, Eq, PartialEq, Serialize, Deserialize)]
pub struct TraceCapture {
    pub schema_version: u32,
    pub trace_id: String,
    pub architecture: TraceArchitecture,
    pub os: TraceOs,
    pub completeness: CaptureCompleteness,
    pub path_scopes: Vec<PathScopeMapping>,
    pub user_sid: Option<String>,
    pub records: Vec<TraceRecord>,
}

#[derive(Clone, Debug, Eq, PartialEq, Serialize, Deserialize)]
pub struct ScopedPath {
    pub scope: TracePathScope,
    pub placeholder: String,
    pub relative_path: String,
}

#[derive(Clone, Debug, Eq, PartialEq, Serialize, Deserialize)]
pub enum NormalizedTarget {
    File {
        path: ScopedPath,
        is_dir: bool,
    },
    RegistryKey {
        key_path: String,
        view: RegistryView,
    },
    RegistryValue {
        key_path: String,
        value_name: String,
        view: RegistryView,
    },
}

#[derive(Clone, Debug, Eq, PartialEq, Serialize, Deserialize)]
pub enum NormalizedOperation {
    Create,
    Modify,
    Delete,
    Rename { to: NormalizedTarget },
}

#[derive(Clone, Copy, Debug, Eq, PartialEq, Serialize, Deserialize)]
pub enum ReplayDisposition {
    Automatic,
    RequiresReview,
    Blocked,
}

#[derive(Clone, Debug, Eq, Ord, PartialEq, PartialOrd, Serialize, Deserialize)]
pub enum ReviewReason {
    CaptureIncomplete,
    RecordIncomplete,
    MissingBeforeState,
    UnexpectedBeforeState,
    BeforeStateKindMismatch,
    SharedModification,
    LowOwnershipConfidence,
    UnscopedPath,
    RenameTargetKindMismatch,
}

#[derive(Clone, Debug, Eq, PartialEq, Serialize, Deserialize)]
pub struct NormalizedTraceRecord {
    pub sequence: u64,
    pub operation: NormalizedOperation,
    pub target: NormalizedTarget,
    pub before_state: Option<TraceBeforeState>,
    pub ownership_confidence: Confidence,
    pub shared_resource: bool,
    pub metadata: BTreeMap<String, String>,
    pub disposition: ReplayDisposition,
    pub review_reasons: Vec<ReviewReason>,
}

#[derive(Clone, Debug, Default, Eq, PartialEq, Serialize, Deserialize)]
pub struct ReplaySummary {
    pub automatic: usize,
    pub requires_review: usize,
    pub blocked: usize,
    pub can_auto_apply: bool,
}

#[derive(Clone, Debug, Eq, PartialEq, Serialize, Deserialize)]
pub struct NormalizedTrace {
    pub schema_version: u32,
    pub trace_id: String,
    pub architecture: TraceArchitecture,
    pub os: TraceOs,
    pub records: Vec<NormalizedTraceRecord>,
    pub replay: ReplaySummary,
}

#[derive(Clone, Debug, Error, Eq, PartialEq)]
pub enum TraceValidationError {
    #[error("unsupported trace schema version {0}")]
    UnsupportedSchemaVersion(u32),
    #[error("trace id is empty")]
    EmptyTraceId,
    #[error("duplicate trace record sequence {0}")]
    DuplicateSequence(u64),
    #[error("invalid normalized trace: {0}")]
    InvalidNormalizedTrace(String),
}

pub fn parse_trace_capture(json: &str) -> Result<TraceCapture, serde_json::Error> {
    serde_json::from_str(json)
}

pub fn normalized_trace_json(trace: &NormalizedTrace) -> Result<String, serde_json::Error> {
    serde_json::to_string_pretty(trace)
}

pub fn normalize_trace(capture: &TraceCapture) -> Result<NormalizedTrace, TraceValidationError> {
    if capture.schema_version != TRACE_SCHEMA_VERSION {
        return Err(TraceValidationError::UnsupportedSchemaVersion(
            capture.schema_version,
        ));
    }
    if capture.trace_id.trim().is_empty() {
        return Err(TraceValidationError::EmptyTraceId);
    }
    let mut sequences = BTreeSet::new();
    for record in &capture.records {
        if !sequences.insert(record.sequence) {
            return Err(TraceValidationError::DuplicateSequence(record.sequence));
        }
    }

    let mut ordered = capture.records.iter().collect::<Vec<_>>();
    ordered.sort_by_cached_key(|record| (record.sequence, target_sort_key(&record.target)));
    let path_scopes = PreparedPathScopes::new(&capture.path_scopes);
    let records = ordered
        .into_iter()
        .map(|record| normalize_record(capture, &path_scopes, record))
        .collect::<Vec<_>>();
    let mut replay = ReplaySummary::default();
    for record in &records {
        match record.disposition {
            ReplayDisposition::Automatic => replay.automatic += 1,
            ReplayDisposition::RequiresReview => replay.requires_review += 1,
            ReplayDisposition::Blocked => replay.blocked += 1,
        }
    }
    replay.can_auto_apply =
        !records.is_empty() && replay.requires_review == 0 && replay.blocked == 0;
    Ok(NormalizedTrace {
        schema_version: capture.schema_version,
        trace_id: capture.trace_id.clone(),
        architecture: capture.architecture.clone(),
        os: capture.os.clone(),
        records,
        replay,
    })
}

pub fn validate_normalized_trace(
    trace: &NormalizedTrace,
    max_records: usize,
) -> Result<(), TraceValidationError> {
    let invalid = |detail: &str| TraceValidationError::InvalidNormalizedTrace(detail.into());
    if trace.schema_version != TRACE_SCHEMA_VERSION {
        return Err(invalid("unsupported normalized trace schema"));
    }
    if trace.trace_id.trim().is_empty() || trace.records.is_empty() {
        return Err(invalid("normalized trace id and records must be non-empty"));
    }
    if trace.records.len() > max_records {
        return Err(invalid("normalized trace contains too many records"));
    }
    let mut sequences = BTreeSet::new();
    let mut automatic = 0usize;
    let mut review = 0usize;
    let mut blocked = 0usize;
    let mut previous = None;
    for record in &trace.records {
        if !sequences.insert(record.sequence) {
            return Err(invalid("duplicate normalized trace sequence"));
        }
        if previous.is_some_and(|prior| record.sequence <= prior) {
            return Err(invalid(
                "normalized trace records must be sorted by sequence",
            ));
        }
        previous = Some(record.sequence);
        validate_before_state_evidence(record.before_state.as_ref())?;
        validate_record_metadata(record)?;
        validate_record_review_evidence(record)?;
        validate_replay_disposition(record)?;
        validate_normalized_operation_target(&record.operation, &record.target)?;
        match record.disposition {
            ReplayDisposition::Automatic => automatic += 1,
            ReplayDisposition::RequiresReview => review += 1,
            ReplayDisposition::Blocked => blocked += 1,
        }
    }
    if trace.replay.automatic != automatic
        || trace.replay.requires_review != review
        || trace.replay.blocked != blocked
        || trace.replay.can_auto_apply != (review == 0 && blocked == 0)
    {
        return Err(invalid("normalized replay summary does not match records"));
    }
    if normalized_trace_contains_unredacted_identity(trace) {
        return Err(invalid(
            "normalized trace contains potential unredacted user or machine identity",
        ));
    }
    Ok(())
}

fn contains_unredacted_identity_text(text: &str) -> bool {
    fn ascii_ci(haystack: &[u8], needle: &[u8]) -> bool {
        haystack
            .windows(needle.len())
            .any(|window| window.eq_ignore_ascii_case(needle))
    }
    let bytes = text.as_bytes();
    let c_users = bytes.windows(9).any(|window| {
        window[0].eq_ignore_ascii_case(&b'c')
            && window[1] == b':'
            && matches!(window[2], b'\\' | b'/')
            && window[3..8].eq_ignore_ascii_case(b"users")
            && matches!(window[8], b'\\' | b'/')
    });
    c_users
        || ascii_ci(bytes, b"s-1-5-21-")
        || ascii_ci(bytes, b"token=")
        || ascii_ci(bytes, b"password=")
}

fn normalized_target_contains_unredacted_identity(target: &NormalizedTarget) -> bool {
    match target {
        NormalizedTarget::File { path, .. } => {
            contains_unredacted_identity_text(&path.placeholder)
                || contains_unredacted_identity_text(&path.relative_path)
        }
        NormalizedTarget::RegistryKey { key_path, .. } => {
            contains_unredacted_identity_text(key_path)
        }
        NormalizedTarget::RegistryValue {
            key_path,
            value_name,
            ..
        } => {
            contains_unredacted_identity_text(key_path)
                || contains_unredacted_identity_text(value_name)
        }
    }
}

fn normalized_trace_contains_unredacted_identity(trace: &NormalizedTrace) -> bool {
    contains_unredacted_identity_text(&trace.trace_id)
        || contains_unredacted_identity_text(&trace.os.product)
        || contains_unredacted_identity_text(&trace.os.version)
        || trace.records.iter().any(|record| {
            normalized_target_contains_unredacted_identity(&record.target)
                || matches!(
                    &record.operation,
                    NormalizedOperation::Rename { to }
                        if normalized_target_contains_unredacted_identity(to)
                )
                || record.metadata.iter().any(|(key, value)| {
                    contains_unredacted_identity_text(key)
                        || contains_unredacted_identity_text(value)
                })
                || record
                    .before_state
                    .as_ref()
                    .is_some_and(|state| match state {
                        TraceBeforeState::File { sha256, .. } => {
                            contains_unredacted_identity_text(sha256)
                        }
                        TraceBeforeState::RegistryValue { data_type, sha256 } => {
                            contains_unredacted_identity_text(data_type)
                                || contains_unredacted_identity_text(sha256)
                        }
                        TraceBeforeState::Absent | TraceBeforeState::RegistryKey => false,
                    })
        })
}

fn validate_before_state_evidence(
    before_state: Option<&TraceBeforeState>,
) -> Result<(), TraceValidationError> {
    let digest = match before_state {
        Some(TraceBeforeState::File { sha256, .. })
        | Some(TraceBeforeState::RegistryValue { sha256, .. }) => sha256,
        _ => return Ok(()),
    };
    if digest.len() != 64
        || !digest
            .bytes()
            .all(|byte| byte.is_ascii_digit() || matches!(byte, b'a'..=b'f'))
    {
        return Err(TraceValidationError::InvalidNormalizedTrace(
            "before-state digest is not canonical lowercase SHA-256 hex".into(),
        ));
    }
    Ok(())
}

fn is_canonical_sha256(digest: &str) -> bool {
    digest.len() == 64
        && digest
            .bytes()
            .all(|byte| byte.is_ascii_digit() || matches!(byte, b'a'..=b'f'))
}

fn validate_record_metadata(record: &NormalizedTraceRecord) -> Result<(), TraceValidationError> {
    if let Some(digest) = record.metadata.get("post_capture_file_sha256")
        && !is_canonical_sha256(digest)
    {
        return Err(TraceValidationError::InvalidNormalizedTrace(
            "post-capture file hash metadata is not canonical lowercase SHA-256 hex".into(),
        ));
    }
    for key in ["attribution_process_id", "attribution_process_sequence"] {
        if let Some(value) = record.metadata.get(key)
            && (value.is_empty() || !value.bytes().all(|byte| byte.is_ascii_digit()))
        {
            return Err(TraceValidationError::InvalidNormalizedTrace(
                "capture attribution process identifiers must be decimal digits".into(),
            ));
        }
    }
    if let Some(value) = record.metadata.get("attribution_process_start_time")
        && (value.is_empty()
            || value.len() > 128
            || !value.contains('T')
            || value.chars().any(char::is_control))
    {
        return Err(TraceValidationError::InvalidNormalizedTrace(
            "capture attribution process start time is malformed".into(),
        ));
    }
    if let Some(value) = record.metadata.get("attribution_image_path")
        && (value.is_empty() || value.len() > 4096 || value.chars().any(char::is_control))
    {
        return Err(TraceValidationError::InvalidNormalizedTrace(
            "capture attribution image path is malformed".into(),
        ));
    }
    if let Some(value) = record.metadata.get("capture_process_include_option")
        && value != "exact-image-path"
    {
        return Err(TraceValidationError::InvalidNormalizedTrace(
            "capture process-inclusion provenance is malformed".into(),
        ));
    }
    Ok(())
}

fn validate_record_review_evidence(
    record: &NormalizedTraceRecord,
) -> Result<(), TraceValidationError> {
    let mut required = Vec::new();
    if record.shared_resource {
        required.push(ReviewReason::SharedModification);
    }
    if record.ownership_confidence == Confidence::Low {
        required.push(ReviewReason::LowOwnershipConfidence);
    }
    let before_required = matches!(
        record.operation,
        NormalizedOperation::Modify
            | NormalizedOperation::Delete
            | NormalizedOperation::Rename { .. }
    );
    if before_required {
        match &record.before_state {
            None | Some(TraceBeforeState::Absent) => {
                required.push(ReviewReason::MissingBeforeState)
            }
            Some(before_state)
                if !normalized_before_state_matches_target(before_state, &record.target) =>
            {
                required.push(ReviewReason::BeforeStateKindMismatch);
            }
            Some(_) => {}
        }
    } else if record
        .before_state
        .as_ref()
        .is_some_and(|state| !matches!(state, TraceBeforeState::Absent))
    {
        required.push(ReviewReason::UnexpectedBeforeState);
    }
    if let NormalizedOperation::Rename { to } = &record.operation
        && !same_normalized_target_kind(&record.target, to)
    {
        required.push(ReviewReason::RenameTargetKindMismatch);
    }
    if required
        .iter()
        .any(|reason| !record.review_reasons.contains(reason))
    {
        return Err(TraceValidationError::InvalidNormalizedTrace(
            "normalized trace record omits required review evidence".into(),
        ));
    }
    Ok(())
}

fn normalized_before_state_matches_target(
    before_state: &TraceBeforeState,
    target: &NormalizedTarget,
) -> bool {
    match (before_state, target) {
        (
            TraceBeforeState::File {
                is_dir: before_is_dir,
                ..
            },
            NormalizedTarget::File { is_dir, .. },
        ) => before_is_dir == is_dir,
        (TraceBeforeState::RegistryKey, NormalizedTarget::RegistryKey { .. }) => true,
        (TraceBeforeState::RegistryValue { .. }, NormalizedTarget::RegistryValue { .. }) => true,
        _ => false,
    }
}

fn same_normalized_target_kind(left: &NormalizedTarget, right: &NormalizedTarget) -> bool {
    match (left, right) {
        (
            NormalizedTarget::File {
                is_dir: left_is_dir,
                ..
            },
            NormalizedTarget::File {
                is_dir: right_is_dir,
                ..
            },
        ) => left_is_dir == right_is_dir,
        (NormalizedTarget::RegistryKey { .. }, NormalizedTarget::RegistryKey { .. }) => true,
        (NormalizedTarget::RegistryValue { .. }, NormalizedTarget::RegistryValue { .. }) => true,
        _ => false,
    }
}

fn validate_replay_disposition(record: &NormalizedTraceRecord) -> Result<(), TraceValidationError> {
    let mut sorted_reasons = record.review_reasons.clone();
    sorted_reasons.sort();
    sorted_reasons.dedup();
    if sorted_reasons != record.review_reasons {
        return Err(TraceValidationError::InvalidNormalizedTrace(format!(
            "record {} replay review reasons are not sorted unique review evidence: actual {:?}, expected {:?}",
            record.sequence, record.review_reasons, sorted_reasons
        )));
    }
    let blocked = record
        .review_reasons
        .contains(&ReviewReason::RecordIncomplete);
    let expected = if blocked {
        ReplayDisposition::Blocked
    } else if record.review_reasons.is_empty() {
        ReplayDisposition::Automatic
    } else {
        ReplayDisposition::RequiresReview
    };
    if record.disposition != expected {
        return Err(TraceValidationError::InvalidNormalizedTrace(format!(
            "record {} replay disposition does not match sorted unique review reasons: actual {:?}, expected {:?}, reasons {:?}",
            record.sequence, record.disposition, expected, record.review_reasons
        )));
    }
    Ok(())
}

fn validate_normalized_operation_target(
    operation: &NormalizedOperation,
    target: &NormalizedTarget,
) -> Result<(), TraceValidationError> {
    validate_normalized_target(target)?;
    if let NormalizedOperation::Rename { to } = operation {
        validate_normalized_target(to)?;
    }
    Ok(())
}

fn validate_normalized_target(target: &NormalizedTarget) -> Result<(), TraceValidationError> {
    match target {
        NormalizedTarget::File { path, .. } => validate_scoped_path(path),
        NormalizedTarget::RegistryKey { key_path, .. } => validate_registry_key(key_path),
        NormalizedTarget::RegistryValue {
            key_path,
            value_name,
            ..
        } => {
            validate_registry_key(key_path)?;
            if value_name.len() > 512 || value_name.chars().any(char::is_control) {
                return Err(TraceValidationError::InvalidNormalizedTrace(
                    "registry value name is too long or contains control characters".into(),
                ));
            }
            Ok(())
        }
    }
}

fn valid_path_placeholder(placeholder: &str) -> bool {
    let Some(inner) = placeholder
        .strip_prefix('<')
        .and_then(|value| value.strip_suffix('>'))
    else {
        return false;
    };
    placeholder.len() <= 128
        && !inner.is_empty()
        && inner.chars().all(|character| {
            !character.is_control() && !matches!(character, '/' | '\\' | '<' | '>' | ':')
        })
}

fn validate_scoped_path(path: &ScopedPath) -> Result<(), TraceValidationError> {
    let invalid = || {
        TraceValidationError::InvalidNormalizedTrace(
            "file trace target is unmapped or outside the scoped portable path format".into(),
        )
    };
    let is_root = path.relative_path == ".";
    if !valid_path_placeholder(&path.placeholder)
        || matches!(path.scope, TracePathScope::Unmapped)
        || path.relative_path.trim().is_empty()
        || path.relative_path.chars().count() > 4_096
        || path.relative_path.chars().any(|character| {
            character.is_control() || matches!(character, '<' | '>' | '"' | '|' | '?' | '*' | ':')
        })
        || path.relative_path.starts_with('/')
        || path.relative_path.contains(char::from(92))
        || (!is_root
            && path
                .relative_path
                .split('/')
                .any(invalid_portable_file_component))
    {
        return Err(invalid());
    }
    Ok(())
}

fn invalid_portable_file_component(component: &str) -> bool {
    if component.is_empty()
        || component == "."
        || component == ".."
        || component.encode_utf16().count() > 255
        || component.ends_with(['.', ' '])
    {
        return true;
    }
    let stem = component.split('.').next().unwrap_or(component);
    let stem = stem.to_ascii_uppercase();
    matches!(
        stem.as_str(),
        "CON"
            | "PRN"
            | "AUX"
            | "NUL"
            | "COM1"
            | "COM2"
            | "COM3"
            | "COM4"
            | "COM5"
            | "COM6"
            | "COM7"
            | "COM8"
            | "COM9"
            | "LPT1"
            | "LPT2"
            | "LPT3"
            | "LPT4"
            | "LPT5"
            | "LPT6"
            | "LPT7"
            | "LPT8"
            | "LPT9"
    )
}

fn validate_registry_key(key_path: &str) -> Result<(), TraceValidationError> {
    let invalid = || {
        TraceValidationError::InvalidNormalizedTrace(
            "registry trace target is outside supported portable registry roots".into(),
        )
    };
    if key_path.trim().is_empty()
        || key_path.chars().count() > 2_048
        || key_path.chars().any(char::is_control)
    {
        return Err(invalid());
    }
    let normalized = key_path.replace('/', "\\").to_uppercase();
    let remainder = [
        "HKCU\\",
        "HKLM\\",
        "HKEY_CURRENT_USER\\",
        "HKEY_LOCAL_MACHINE\\",
        r"HKU\<USERSID>\",
        r"HKEY_USERS\<USERSID>\",
    ]
    .iter()
    .find_map(|prefix| normalized.strip_prefix(prefix))
    .or_else(|| {
        ["HKU\\", "HKEY_USERS\\"]
            .iter()
            .find_map(|prefix| normalized.strip_prefix(prefix))
            .and_then(|remainder| {
                let first_component = remainder.split('\\').next().unwrap_or_default();
                (!is_sid_component(first_component)).then_some(remainder)
            })
    });
    let Some(remainder) = remainder else {
        return Err(invalid());
    };
    if remainder.is_empty()
        || normalized.split(char::from(92)).any(|component| {
            component.is_empty() || component == ".." || component.encode_utf16().count() > 255
        })
    {
        return Err(invalid());
    }
    Ok(())
}

fn is_sid_component(component: &str) -> bool {
    component.strip_prefix("S-1-").is_some_and(|remainder| {
        !remainder.is_empty()
            && remainder
                .chars()
                .all(|character| character.is_ascii_digit() || character == '-')
    })
}

struct PreparedMapping {
    scope: TracePathScope,
    placeholder: String,
    normalized_root: String,
}

struct PreparedPathScopes {
    mappings: Vec<PreparedMapping>,
}

impl PreparedPathScopes {
    fn new(mappings: &[PathScopeMapping]) -> Self {
        let mut prepared = mappings
            .iter()
            .map(|mapping| PreparedMapping {
                scope: mapping.scope.clone(),
                placeholder: mapping.placeholder.clone(),
                normalized_root: normalize_path_text(&mapping.root)
                    .trim_end_matches('\\')
                    .to_string(),
            })
            .collect::<Vec<_>>();
        prepared.sort_by_key(|mapping| std::cmp::Reverse(mapping.normalized_root.len()));
        Self { mappings: prepared }
    }

    fn scope_file_path(&self, path: &str) -> (ScopedPath, bool) {
        let normalized_path = normalize_path_text(path);
        if has_dot_path_components(&normalized_path) {
            return unmapped_scoped_path(normalized_path);
        }
        for mapping in &self.mappings {
            let root = &mapping.normalized_root;
            if normalized_path.eq_ignore_ascii_case(root) {
                return (
                    ScopedPath {
                        scope: mapping.scope.clone(),
                        placeholder: mapping.placeholder.clone(),
                        relative_path: ".".into(),
                    },
                    false,
                );
            }
            if normalized_path.len() > root.len() + 1
                && normalized_path
                    .get(..root.len())
                    .is_some_and(|head| head.eq_ignore_ascii_case(root))
                && normalized_path.as_bytes().get(root.len()) == Some(&b'\\')
            {
                return (
                    ScopedPath {
                        scope: mapping.scope.clone(),
                        placeholder: mapping.placeholder.clone(),
                        relative_path: normalized_path[root.len() + 1..].replace('\\', "/"),
                    },
                    false,
                );
            }
        }
        unmapped_scoped_path(normalized_path)
    }
}

fn normalize_record(
    capture: &TraceCapture,
    path_scopes: &PreparedPathScopes,
    record: &TraceRecord,
) -> NormalizedTraceRecord {
    let mut review_reasons = Vec::new();
    if capture.completeness != CaptureCompleteness::Complete {
        review_reasons.push(ReviewReason::CaptureIncomplete);
    }
    if !record.complete {
        review_reasons.push(ReviewReason::RecordIncomplete);
    }
    if record.shared_resource {
        review_reasons.push(ReviewReason::SharedModification);
    }
    if record.ownership_confidence == Confidence::Low {
        review_reasons.push(ReviewReason::LowOwnershipConfidence);
    }

    let before_required = matches!(
        record.operation,
        TraceOperation::Modify | TraceOperation::Delete | TraceOperation::Rename { .. }
    );
    if before_required {
        match &record.before_state {
            None | Some(TraceBeforeState::Absent) => {
                review_reasons.push(ReviewReason::MissingBeforeState);
            }
            Some(before_state) if !before_state_matches_target(before_state, &record.target) => {
                review_reasons.push(ReviewReason::BeforeStateKindMismatch);
            }
            Some(_) => {}
        }
    } else if record
        .before_state
        .as_ref()
        .is_some_and(|state| !matches!(state, TraceBeforeState::Absent))
    {
        review_reasons.push(ReviewReason::UnexpectedBeforeState);
    }

    let (target, target_unscoped) = normalize_target(&record.target, capture, path_scopes);
    if target_unscoped {
        review_reasons.push(ReviewReason::UnscopedPath);
    }
    let operation = match &record.operation {
        TraceOperation::Create => NormalizedOperation::Create,
        TraceOperation::Modify => NormalizedOperation::Modify,
        TraceOperation::Delete => NormalizedOperation::Delete,
        TraceOperation::Rename { to } => {
            if !same_target_kind(&record.target, to) {
                review_reasons.push(ReviewReason::RenameTargetKindMismatch);
            }
            let (to, rename_unscoped) = normalize_target(to, capture, path_scopes);
            if rename_unscoped {
                review_reasons.push(ReviewReason::UnscopedPath);
            }
            NormalizedOperation::Rename { to }
        }
    };
    review_reasons.sort();
    review_reasons.dedup();
    let blocked = review_reasons.contains(&ReviewReason::RecordIncomplete);
    let disposition = if blocked {
        ReplayDisposition::Blocked
    } else if review_reasons.is_empty() {
        ReplayDisposition::Automatic
    } else {
        ReplayDisposition::RequiresReview
    };
    NormalizedTraceRecord {
        sequence: record.sequence,
        operation,
        target,
        before_state: record.before_state.clone(),
        ownership_confidence: record.ownership_confidence,
        shared_resource: record.shared_resource,
        metadata: redacted_metadata(&record.metadata, capture, path_scopes),
        disposition,
        review_reasons,
    }
}

fn normalize_target(
    target: &TraceTarget,
    capture: &TraceCapture,
    path_scopes: &PreparedPathScopes,
) -> (NormalizedTarget, bool) {
    match target {
        TraceTarget::File { path, is_dir } => {
            let (path, unscoped) = path_scopes.scope_file_path(path);
            (
                NormalizedTarget::File {
                    path,
                    is_dir: *is_dir,
                },
                unscoped,
            )
        }
        TraceTarget::RegistryKey { key_path, view } => (
            NormalizedTarget::RegistryKey {
                key_path: redact_registry_identity(key_path, capture.user_sid.as_deref()),
                view: view.clone(),
            },
            false,
        ),
        TraceTarget::RegistryValue {
            key_path,
            value_name,
            view,
        } => (
            NormalizedTarget::RegistryValue {
                key_path: redact_registry_identity(key_path, capture.user_sid.as_deref()),
                value_name: value_name.clone(),
                view: view.clone(),
            },
            false,
        ),
    }
}

fn unmapped_scoped_path(normalized_path: String) -> (ScopedPath, bool) {
    (
        ScopedPath {
            scope: TracePathScope::Unmapped,
            placeholder: "<Unmapped>".into(),
            relative_path: format!(
                "<redacted:{}>",
                stable_hex_digest(normalized_path.as_bytes())
            ),
        },
        true,
    )
}

fn has_dot_path_components(path: &str) -> bool {
    path.split('\\')
        .any(|component| component == "." || component == "..")
}

fn redact_registry_identity(key_path: &str, user_sid: Option<&str>) -> String {
    let normalized = normalize_path_text(key_path);
    if let Some(user_sid) = user_sid.filter(|sid| !sid.trim().is_empty()) {
        normalized
            .split('\\')
            .map(|component| {
                if component.eq_ignore_ascii_case(user_sid) {
                    "<UserSid>"
                } else {
                    component
                }
            })
            .collect::<Vec<_>>()
            .join("\\")
    } else {
        normalized
    }
}

fn redacted_metadata(
    metadata: &BTreeMap<String, String>,
    capture: &TraceCapture,
    path_scopes: &PreparedPathScopes,
) -> BTreeMap<String, String> {
    metadata
        .iter()
        .filter(|(key, _)| retained_metadata_key(key))
        .map(|(key, value)| {
            let value = if key == "attribution_image_path" {
                scoped_metadata_path(value, capture, path_scopes)
            } else {
                value.clone()
            };
            (key.clone(), value)
        })
        .collect()
}

fn scoped_metadata_path(
    path: &str,
    capture: &TraceCapture,
    path_scopes: &PreparedPathScopes,
) -> String {
    let _ = capture;
    let (scoped, _) = path_scopes.scope_file_path(path);
    if scoped.relative_path == "." {
        scoped.placeholder
    } else if scoped.scope == TracePathScope::Unmapped {
        scoped.relative_path
    } else {
        format!("{}/{}", scoped.placeholder, scoped.relative_path)
    }
}

fn retained_metadata_key(key: &str) -> bool {
    matches!(
        key,
        "display_name"
            | "installer_id"
            | "locale"
            | "package_id"
            | "post_capture_file_sha256"
            | "product_id"
            | "publisher"
            | "version"
            | "attribution_image_path"
            | "attribution_process_id"
            | "attribution_process_sequence"
            | "attribution_process_start_time"
            | "capture_process_include_option"
    )
}

fn before_state_matches_target(before_state: &TraceBeforeState, target: &TraceTarget) -> bool {
    match (before_state, target) {
        (
            TraceBeforeState::File {
                is_dir: before_is_dir,
                ..
            },
            TraceTarget::File { is_dir, .. },
        ) => before_is_dir == is_dir,
        (TraceBeforeState::RegistryKey, TraceTarget::RegistryKey { .. }) => true,
        (TraceBeforeState::RegistryValue { .. }, TraceTarget::RegistryValue { .. }) => true,
        _ => false,
    }
}

fn same_target_kind(left: &TraceTarget, right: &TraceTarget) -> bool {
    match (left, right) {
        (
            TraceTarget::File {
                is_dir: left_is_dir,
                ..
            },
            TraceTarget::File {
                is_dir: right_is_dir,
                ..
            },
        ) => left_is_dir == right_is_dir,
        (TraceTarget::RegistryKey { .. }, TraceTarget::RegistryKey { .. }) => true,
        (TraceTarget::RegistryValue { .. }, TraceTarget::RegistryValue { .. }) => true,
        _ => false,
    }
}

fn normalize_path_text(path: &str) -> String {
    let replaced: String = path
        .chars()
        .map(|character| if character == '/' { '\\' } else { character })
        .collect();
    let prefix_len = if replaced.starts_with("\\\\") {
        2
    } else if replaced.starts_with('\\') {
        1
    } else {
        0
    };
    let mut normalized = String::with_capacity(replaced.len());
    normalized.push_str(&replaced[..prefix_len]);
    let mut first = true;
    for component in replaced[prefix_len..]
        .split('\\')
        .filter(|component| !component.is_empty())
    {
        if !first {
            normalized.push('\\');
        }
        first = false;
        normalized.push_str(component);
    }
    normalized
}

fn target_sort_key(target: &TraceTarget) -> String {
    match target {
        TraceTarget::File { path, is_dir } => format!("file:{path}:{is_dir}"),
        TraceTarget::RegistryKey { key_path, view } => format!("key:{key_path}:{view:?}"),
        TraceTarget::RegistryValue {
            key_path,
            value_name,
            view,
        } => format!("value:{key_path}:{value_name}:{view:?}"),
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn capture(records: Vec<TraceRecord>) -> TraceCapture {
        TraceCapture {
            schema_version: TRACE_SCHEMA_VERSION,
            trace_id: "trace-fixture".into(),
            architecture: TraceArchitecture::X64,
            os: TraceOs {
                product: "Windows Server 2022".into(),
                version: "10.0".into(),
                build: 20348,
            },
            completeness: CaptureCompleteness::Complete,
            path_scopes: vec![
                PathScopeMapping {
                    placeholder: "<ProgramFiles>".into(),
                    root: r"C:\Program Files".into(),
                    scope: TracePathScope::ProgramFiles,
                },
                PathScopeMapping {
                    placeholder: "<UserProfile>".into(),
                    root: r"C:\Users\Ada".into(),
                    scope: TracePathScope::UserProfile,
                },
            ],
            user_sid: Some("S-1-5-21-fixture".into()),
            records,
        }
    }

    fn file_record(
        sequence: u64,
        operation: TraceOperation,
        before: Option<TraceBeforeState>,
    ) -> TraceRecord {
        TraceRecord {
            sequence,
            operation,
            target: TraceTarget::File {
                path: r"C:\Users\Ada\AppData\Roaming\Fixture\config.ini".into(),
                is_dir: false,
            },
            before_state: before,
            ownership_confidence: Confidence::High,
            shared_resource: false,
            complete: true,
            metadata: BTreeMap::from([
                ("product_id".into(), "{FIXTURE}".into()),
                ("post_capture_file_sha256".into(), "b".repeat(64)),
                ("attribution_process_id".into(), "4242".into()),
                ("attribution_process_sequence".into(), "977".into()),
                (
                    "attribution_process_start_time".into(),
                    "2026-12-14T13:46:23.378649500+00:00".into(),
                ),
                (
                    "attribution_image_path".into(),
                    r"C:\Users\Ada\Tools\setup.exe".into(),
                ),
                ("command_line".into(), "secret setup invocation".into()),
                ("operator_profile".into(), r"C:\Users\Ada".into()),
            ]),
        }
    }

    fn file_before() -> TraceBeforeState {
        TraceBeforeState::File {
            len_bytes: 12,
            sha256: "a".repeat(64),
            readonly: false,
            is_dir: false,
        }
    }

    #[test]
    fn normalization_is_deterministic_scoped_and_redacted() {
        let input = capture(vec![
            file_record(2, TraceOperation::Delete, Some(file_before())),
            file_record(1, TraceOperation::Create, Some(TraceBeforeState::Absent)),
        ]);
        let first = normalize_trace(&input).unwrap();
        let second = normalize_trace(&input).unwrap();
        assert_eq!(first, second);
        assert_eq!(first.records[0].sequence, 1);
        assert!(first.replay.can_auto_apply);
        let encoded = serde_json::to_string(&first).unwrap();
        assert!(encoded.contains("<UserProfile>"));
        assert!(!encoded.contains("Ada"));
        assert!(encoded.contains("post_capture_file_sha256"));
        assert!(encoded.contains("attribution_process_id"));
        assert!(encoded.contains("attribution_process_sequence"));
        assert!(encoded.contains("attribution_process_start_time"));
        assert!(encoded.contains("<UserProfile>/Tools/setup.exe"));
        assert!(!encoded.contains("command_line"));
        assert!(!encoded.contains("operator_profile"));
    }

    #[test]
    fn duplicate_separators_normalize_and_dot_components_fail_closed() {
        let mut duplicate = file_record(1, TraceOperation::Create, Some(TraceBeforeState::Absent));
        duplicate.target = TraceTarget::File {
            path: r"C:\Program Files\\Fixture\new.exe".into(),
            is_dir: false,
        };
        let normalized = normalize_trace(&capture(vec![duplicate])).unwrap();
        let NormalizedTarget::File { path, .. } = &normalized.records[0].target else {
            panic!("expected file target");
        };
        assert_eq!(path.placeholder, "<ProgramFiles>");
        assert_eq!(path.relative_path, "Fixture/new.exe");
        validate_normalized_trace(&normalized, 100_000).unwrap();

        for lexical_path in [
            r"C:\Program Files\Fixture\..\Outside\evil.dll",
            r"C:\Program Files\Fixture\.\new.exe",
        ] {
            let mut traversal =
                file_record(1, TraceOperation::Create, Some(TraceBeforeState::Absent));
            traversal.target = TraceTarget::File {
                path: lexical_path.into(),
                is_dir: false,
            };
            let normalized = normalize_trace(&capture(vec![traversal])).unwrap();
            let NormalizedTarget::File { path, .. } = &normalized.records[0].target else {
                panic!("expected file target");
            };
            assert_eq!(path.scope, TracePathScope::Unmapped);
            assert!(
                normalized.records[0]
                    .review_reasons
                    .contains(&ReviewReason::UnscopedPath)
            );
        }
    }

    #[test]
    fn shared_validation_accepts_normalized_output_and_rejects_contract_violations() {
        let input = capture(vec![file_record(
            1,
            TraceOperation::Create,
            Some(TraceBeforeState::Absent),
        )]);
        let normalized = normalize_trace(&input).unwrap();
        validate_normalized_trace(&normalized, 100_000).unwrap();

        let mut zero_based = normalized.clone();
        zero_based.records[0].sequence = 0;
        validate_normalized_trace(&zero_based, 100_000).unwrap();

        let mut automatic_with_reason = normalized.clone();
        automatic_with_reason.records[0]
            .review_reasons
            .push(ReviewReason::SharedModification);
        assert!(matches!(
            validate_normalized_trace(&automatic_with_reason, 100_000),
            Err(TraceValidationError::InvalidNormalizedTrace(_))
        ));

        let mut incomplete_capture_review = normalized.clone();
        incomplete_capture_review.records[0].disposition = ReplayDisposition::RequiresReview;
        incomplete_capture_review.records[0]
            .review_reasons
            .push(ReviewReason::CaptureIncomplete);
        incomplete_capture_review.replay = ReplaySummary {
            automatic: 0,
            requires_review: 1,
            blocked: 0,
            can_auto_apply: false,
        };
        validate_normalized_trace(&incomplete_capture_review, 100_000).unwrap();

        let mut incomplete_record_review = normalized.clone();
        incomplete_record_review.records[0].disposition = ReplayDisposition::RequiresReview;
        incomplete_record_review.records[0]
            .review_reasons
            .push(ReviewReason::RecordIncomplete);
        incomplete_record_review.replay = ReplaySummary {
            automatic: 0,
            requires_review: 1,
            blocked: 0,
            can_auto_apply: false,
        };
        assert!(matches!(
            validate_normalized_trace(&incomplete_record_review, 100_000),
            Err(TraceValidationError::InvalidNormalizedTrace(_))
        ));

        let mut duplicate_reason = normalized.clone();
        duplicate_reason.records[0].disposition = ReplayDisposition::RequiresReview;
        duplicate_reason.records[0].review_reasons = vec![
            ReviewReason::SharedModification,
            ReviewReason::SharedModification,
        ];
        duplicate_reason.replay = ReplaySummary {
            automatic: 0,
            requires_review: 1,
            blocked: 0,
            can_auto_apply: false,
        };
        assert!(matches!(
            validate_normalized_trace(&duplicate_reason, 100_000),
            Err(TraceValidationError::InvalidNormalizedTrace(_))
        ));

        let mut shared_with_review = normalized.clone();
        shared_with_review.records[0].shared_resource = true;
        shared_with_review.records[0].disposition = ReplayDisposition::RequiresReview;
        shared_with_review.records[0].review_reasons = vec![ReviewReason::SharedModification];
        shared_with_review.replay = ReplaySummary {
            automatic: 0,
            requires_review: 1,
            blocked: 0,
            can_auto_apply: false,
        };
        validate_normalized_trace(&shared_with_review, 100_000).unwrap();

        let mut shared_without_reason = normalized.clone();
        shared_without_reason.records[0].shared_resource = true;
        assert!(matches!(
            validate_normalized_trace(&shared_without_reason, 100_000),
            Err(TraceValidationError::InvalidNormalizedTrace(_))
        ));

        let mut missing_before = normalized.clone();
        missing_before.records[0].operation = NormalizedOperation::Modify;
        missing_before.records[0].before_state = None;
        assert!(matches!(
            validate_normalized_trace(&missing_before, 100_000),
            Err(TraceValidationError::InvalidNormalizedTrace(_))
        ));

        let mut mismatched_before = normalized.clone();
        mismatched_before.records[0].operation = NormalizedOperation::Modify;
        mismatched_before.records[0].before_state = Some(TraceBeforeState::RegistryKey);
        assert!(matches!(
            validate_normalized_trace(&mismatched_before, 100_000),
            Err(TraceValidationError::InvalidNormalizedTrace(_))
        ));

        let mut unexpected_before = normalized.clone();
        unexpected_before.records[0].before_state = Some(file_before());
        assert!(matches!(
            validate_normalized_trace(&unexpected_before, 100_000),
            Err(TraceValidationError::InvalidNormalizedTrace(_))
        ));

        let mut invalid_digest = normalized.clone();
        invalid_digest.records[0].operation = NormalizedOperation::Modify;
        invalid_digest.records[0].before_state = Some(file_before());
        let Some(TraceBeforeState::File { sha256, .. }) =
            &mut invalid_digest.records[0].before_state
        else {
            panic!("expected file before-state");
        };
        *sha256 = "not-a-sha256-digest".into();
        assert!(matches!(
            validate_normalized_trace(&invalid_digest, 100_000),
            Err(TraceValidationError::InvalidNormalizedTrace(_))
        ));

        let mut invalid_post_capture_hash = normalized.clone();
        invalid_post_capture_hash.records[0]
            .metadata
            .insert("post_capture_file_sha256".into(), "NOT-A-DIGEST".into());
        assert!(matches!(
            validate_normalized_trace(&invalid_post_capture_hash, 100_000),
            Err(TraceValidationError::InvalidNormalizedTrace(_))
        ));

        let mut invalid_attribution_pid = normalized.clone();
        invalid_attribution_pid.records[0]
            .metadata
            .insert("attribution_process_id".into(), "pid-42".into());
        assert!(matches!(
            validate_normalized_trace(&invalid_attribution_pid, 100_000),
            Err(TraceValidationError::InvalidNormalizedTrace(_))
        ));

        let mut invalid_attribution_start = normalized.clone();
        invalid_attribution_start.records[0]
            .metadata
            .insert("attribution_process_start_time".into(), "not-a-time".into());
        assert!(matches!(
            validate_normalized_trace(&invalid_attribution_start, 100_000),
            Err(TraceValidationError::InvalidNormalizedTrace(_))
        ));

        let mut mismatched_file_shape = normalized.clone();
        mismatched_file_shape.records[0].operation = NormalizedOperation::Modify;
        mismatched_file_shape.records[0].before_state = Some(file_before());
        let Some(TraceBeforeState::File { is_dir, .. }) =
            &mut mismatched_file_shape.records[0].before_state
        else {
            panic!("expected file before-state");
        };
        *is_dir = true;
        assert!(matches!(
            validate_normalized_trace(&mismatched_file_shape, 100_000),
            Err(TraceValidationError::InvalidNormalizedTrace(_))
        ));

        let mut mismatched_rename_shape = normalized.clone();
        let rename_target = match &mismatched_rename_shape.records[0].target {
            NormalizedTarget::File { path, .. } => NormalizedTarget::File {
                path: path.clone(),
                is_dir: true,
            },
            _ => panic!("fixture target must be a file"),
        };
        mismatched_rename_shape.records[0].operation =
            NormalizedOperation::Rename { to: rename_target };
        mismatched_rename_shape.records[0].before_state = Some(file_before());
        assert!(matches!(
            validate_normalized_trace(&mismatched_rename_shape, 100_000),
            Err(TraceValidationError::InvalidNormalizedTrace(_))
        ));

        let mut invalid_path = normalized.clone();
        let NormalizedTarget::File { path, .. } = &mut invalid_path.records[0].target else {
            panic!("fixture target must be a file");
        };
        path.relative_path = r"Fixture\config.ini".into();
        assert!(matches!(
            validate_normalized_trace(&invalid_path, 100_000),
            Err(TraceValidationError::InvalidNormalizedTrace(_))
        ));

        let mut invalid_summary = normalized.clone();
        invalid_summary.replay.automatic = 0;
        assert!(matches!(
            validate_normalized_trace(&invalid_summary, 100_000),
            Err(TraceValidationError::InvalidNormalizedTrace(_))
        ));

        let mut unredacted = normalized;
        unredacted.records[0]
            .metadata
            .insert("profile".into(), "C:/Users/Ada/AppData".into());
        assert!(matches!(
            validate_normalized_trace(&unredacted, 100_000),
            Err(TraceValidationError::InvalidNormalizedTrace(_))
        ));
    }

    #[test]
    fn shared_validation_rejects_malformed_portable_targets() {
        let input = capture(vec![file_record(
            1,
            TraceOperation::Create,
            Some(TraceBeforeState::Absent),
        )]);
        let normalized = normalize_trace(&input).unwrap();
        validate_normalized_trace(&normalized, 100_000).unwrap();

        for relative_path in [
            "Fixture/CON".to_string(),
            "Fixture/con.txt".to_string(),
            "Fixture/NUL".to_string(),
            "Fixture/file.txt:stream".to_string(),
            "Fixture/trailing.".to_string(),
            "Fixture/trailing ".to_string(),
            format!("Fixture/control{}.txt", '\u{7}'),
            format!("Fixture/{}", "a".repeat(256)),
        ] {
            let mut malformed = normalized.clone();
            let NormalizedTarget::File { path, .. } = &mut malformed.records[0].target else {
                panic!("fixture target must be a file");
            };
            path.relative_path = relative_path;
            assert!(
                matches!(
                    validate_normalized_trace(&malformed, 100_000),
                    Err(TraceValidationError::InvalidNormalizedTrace(_))
                ),
                "malformed portable file path was accepted"
            );
        }

        let long_key_component = format!(r"HKCU\{}", "a".repeat(256));
        for key_path in [
            r"HKCU\".to_string(),
            format!("HKCU{}{}Software", char::from(92), char::from(92)),
            r"HKCU\Software\..".to_string(),
            format!(r"HKCU\Software\{}", '\u{7}'),
            r"HKU\S-1-5-21-100-200-300-1001\Software\Fixture".to_string(),
            r"HKEY_USERS\S-1-5-80-123456789-123456789-123456789-123456789\Software\Fixture"
                .to_string(),
            long_key_component,
        ] {
            let mut malformed = normalized.clone();
            malformed.records[0].target = NormalizedTarget::RegistryKey {
                key_path,
                view: RegistryView::X64,
            };
            assert!(
                matches!(
                    validate_normalized_trace(&malformed, 100_000),
                    Err(TraceValidationError::InvalidNormalizedTrace(_))
                ),
                "malformed portable registry key was accepted"
            );
        }

        let mut valid_registry = normalized.clone();
        valid_registry.records[0].target = NormalizedTarget::RegistryKey {
            key_path: r"HKCU\Software\Fixture".into(),
            view: RegistryView::X64,
        };
        validate_normalized_trace(&valid_registry, 100_000).unwrap();

        let mut valid_custom_hive = normalized.clone();
        valid_custom_hive.records[0].target = NormalizedTarget::RegistryKey {
            key_path: r"HKEY_USERS\WCHiveProbe\Software\Fixture".into(),
            view: RegistryView::X64,
        };
        validate_normalized_trace(&valid_custom_hive, 100_000).unwrap();
    }

    #[test]
    fn shared_low_confidence_unscoped_and_missing_before_state_require_review() {
        let mut shared = file_record(1, TraceOperation::Modify, None);
        shared.shared_resource = true;
        shared.ownership_confidence = Confidence::Low;
        shared.target = TraceTarget::File {
            path: r"C:\Outside\shared.dll".into(),
            is_dir: false,
        };
        let normalized = normalize_trace(&capture(vec![shared])).unwrap();
        assert_eq!(
            normalized.records[0].disposition,
            ReplayDisposition::RequiresReview
        );
        for reason in [
            ReviewReason::MissingBeforeState,
            ReviewReason::SharedModification,
            ReviewReason::LowOwnershipConfidence,
            ReviewReason::UnscopedPath,
        ] {
            assert!(normalized.records[0].review_reasons.contains(&reason));
        }
        assert!(!normalized.replay.can_auto_apply);
    }

    #[test]
    fn capture_incomplete_records_require_review_but_are_not_blocked() {
        let mut capture = capture(vec![file_record(
            1,
            TraceOperation::Create,
            Some(TraceBeforeState::Absent),
        )]);
        capture.completeness = CaptureCompleteness::DroppedEvents;
        let normalized = normalize_trace(&capture).unwrap();
        assert_eq!(
            normalized.records[0].disposition,
            ReplayDisposition::RequiresReview
        );
        assert!(
            normalized.records[0]
                .review_reasons
                .contains(&ReviewReason::CaptureIncomplete)
        );
        assert!(
            !normalized.records[0]
                .review_reasons
                .contains(&ReviewReason::RecordIncomplete)
        );
        assert!(!normalized.replay.can_auto_apply);
    }

    #[test]
    fn incomplete_records_are_blocked_not_auto_applied() {
        let mut capture = capture(vec![file_record(
            1,
            TraceOperation::Delete,
            Some(file_before()),
        )]);
        capture.completeness = CaptureCompleteness::DroppedEvents;
        capture.records[0].complete = false;
        let normalized = normalize_trace(&capture).unwrap();
        assert_eq!(
            normalized.records[0].disposition,
            ReplayDisposition::Blocked
        );
        assert!(
            normalized.records[0]
                .review_reasons
                .contains(&ReviewReason::CaptureIncomplete)
        );
        assert!(
            normalized.records[0]
                .review_reasons
                .contains(&ReviewReason::RecordIncomplete)
        );
        assert!(!normalized.replay.can_auto_apply);
    }

    #[test]
    fn rename_and_registry_identities_are_scoped_and_redacted() {
        let rename = TraceRecord {
            sequence: 1,
            operation: TraceOperation::Rename {
                to: TraceTarget::File {
                    path: r"C:\Program Files\Fixture\new.exe".into(),
                    is_dir: false,
                },
            },
            target: TraceTarget::File {
                path: r"C:\Users\Ada\AppData\Roaming\Fixture\old.exe".into(),
                is_dir: false,
            },
            before_state: Some(file_before()),
            ownership_confidence: Confidence::Medium,
            shared_resource: false,
            complete: true,
            metadata: BTreeMap::new(),
        };
        let registry = TraceRecord {
            sequence: 2,
            operation: TraceOperation::Modify,
            target: TraceTarget::RegistryValue {
                key_path: r"HKU\S-1-5-21-fixture\Software\Fixture".into(),
                value_name: "InstallPath".into(),
                view: RegistryView::X64,
            },
            before_state: Some(TraceBeforeState::RegistryValue {
                data_type: "string".into(),
                sha256: "a".repeat(64),
            }),
            ownership_confidence: Confidence::Medium,
            shared_resource: false,
            complete: true,
            metadata: BTreeMap::new(),
        };
        let normalized = normalize_trace(&capture(vec![rename, registry])).unwrap();
        assert_eq!(normalized.replay.automatic, 2);
        let NormalizedOperation::Rename { to } = &normalized.records[0].operation else {
            panic!("expected rename");
        };
        let NormalizedTarget::File { path, .. } = to else {
            panic!("expected file target");
        };
        assert_eq!(path.placeholder, "<ProgramFiles>");
        assert_eq!(path.relative_path, "Fixture/new.exe");
        let NormalizedTarget::RegistryValue { key_path, .. } = &normalized.records[1].target else {
            panic!("expected registry value");
        };
        assert!(key_path.contains("<UserSid>"));
        assert!(!key_path.contains("S-1-5-21-fixture"));
    }

    #[test]
    fn absent_before_state_and_rename_kind_mismatch_require_review() {
        let mut absent_before =
            file_record(1, TraceOperation::Delete, Some(TraceBeforeState::Absent));
        absent_before.operation = TraceOperation::Rename {
            to: TraceTarget::RegistryKey {
                key_path: r"HKCU\Software\Fixture".into(),
                view: RegistryView::X64,
            },
        };
        let normalized = normalize_trace(&capture(vec![absent_before])).unwrap();
        let record = &normalized.records[0];
        assert_eq!(record.disposition, ReplayDisposition::RequiresReview);
        assert!(
            record
                .review_reasons
                .contains(&ReviewReason::MissingBeforeState)
        );
        assert!(
            record
                .review_reasons
                .contains(&ReviewReason::RenameTargetKindMismatch)
        );

        let mut wrong_file_shape = file_record(1, TraceOperation::Modify, Some(file_before()));
        let Some(TraceBeforeState::File { is_dir, .. }) = &mut wrong_file_shape.before_state else {
            panic!("expected file before-state");
        };
        *is_dir = true;
        let normalized = normalize_trace(&capture(vec![wrong_file_shape])).unwrap();
        assert!(
            normalized.records[0]
                .review_reasons
                .contains(&ReviewReason::BeforeStateKindMismatch)
        );

        let file_to_directory_rename = file_record(
            1,
            TraceOperation::Rename {
                to: TraceTarget::File {
                    path: r"C:\Users\Ada\AppData\Roaming\Fixture\directory".into(),
                    is_dir: true,
                },
            },
            Some(file_before()),
        );
        let normalized = normalize_trace(&capture(vec![file_to_directory_rename])).unwrap();
        assert!(
            normalized.records[0]
                .review_reasons
                .contains(&ReviewReason::RenameTargetKindMismatch)
        );
    }

    #[test]
    fn duplicate_sequences_and_wrong_schema_are_rejected() {
        let record = file_record(1, TraceOperation::Create, Some(TraceBeforeState::Absent));
        let duplicate = capture(vec![record.clone(), record]);
        assert_eq!(
            normalize_trace(&duplicate),
            Err(TraceValidationError::DuplicateSequence(1))
        );
        let mut wrong_schema = capture(vec![]);
        wrong_schema.schema_version = 99;
        assert_eq!(
            normalize_trace(&wrong_schema),
            Err(TraceValidationError::UnsupportedSchemaVersion(99))
        );
    }
}
