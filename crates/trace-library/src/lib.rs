use std::collections::BTreeMap;
use std::io::{Cursor, Read, Write};
use std::path::{Path, PathBuf};

use sha2::{Digest as _, Sha256};

use base64::Engine as _;
use serde::{Deserialize, Serialize};
use thiserror::Error;
use wcleaner_tracing::{NormalizedTrace, ReplayDisposition, validate_normalized_trace};

pub const TRACE_LOG_SCHEMA_VERSION: u32 = 1;
pub const MAX_TRACE_ARCHIVE_BYTES: u64 = 16 * 1024 * 1024;
pub const MAX_TRACE_RECORDS: usize = 100_000;
pub const TRACE_LOG_EXTENSION: &str = "wctrace.json";
pub const MAX_TRACE_ICON_BYTES: usize = 256 * 1024;
pub const TRACE_ZIP_SCHEMA_VERSION: u32 = 1;

const TRACE_SUMMARY_INDEX_FILE: &str = ".summary-index.json";
const TRACE_SUMMARY_INDEX_SCHEMA_VERSION: u32 = 1;
const MAX_TRACE_SUMMARY_INDEX_BYTES: u64 = 4 * 1024 * 1024;

#[derive(Clone, Copy, Debug, Eq, PartialEq, Serialize, Deserialize)]
#[serde(rename_all = "kebab-case")]
pub enum TraceIconFormat {
    Png,
    Ico,
}

#[derive(Clone, Debug, Eq, PartialEq, Serialize, Deserialize)]
pub struct TraceLogIcon {
    pub format: TraceIconFormat,
    pub data_base64: String,
}

#[derive(Clone, Debug, Eq, PartialEq, Serialize, Deserialize)]
struct TraceZipManifest {
    schema_version: u32,
    trace_file: String,
    icon_file: Option<String>,
}

#[derive(Clone, Debug, Eq, PartialEq, Serialize, Deserialize)]
struct TraceSummaryIndex {
    schema_version: u32,
    entries: BTreeMap<String, TraceSummaryIndexEntry>,
}

impl TraceSummaryIndex {
    fn empty() -> Self {
        Self {
            schema_version: TRACE_SUMMARY_INDEX_SCHEMA_VERSION,
            entries: BTreeMap::new(),
        }
    }
}

#[derive(Clone, Debug, Eq, PartialEq, Serialize, Deserialize)]
struct TraceSummaryIndexEntry {
    source_len: u64,
    source_sha256: String,
    summary: TraceLogSummary,
}

enum SummaryIndexState {
    Missing,
    Corrupt,
    Valid(TraceSummaryIndex),
}

#[derive(Clone, Debug, Eq, PartialEq, Serialize, Deserialize)]
pub struct TraceLog {
    pub schema_version: u32,
    pub log_id: String,
    pub display_name: String,
    pub product_id: Option<String>,
    pub version: Option<String>,
    pub created_epoch_seconds: u64,
    #[serde(default)]
    pub icon: Option<TraceLogIcon>,
    pub normalized_trace: NormalizedTrace,
}

#[derive(Clone, Debug, Eq, PartialEq, Serialize, Deserialize)]
pub struct TraceLogSummary {
    pub log_id: String,
    pub display_name: String,
    pub product_id: Option<String>,
    pub version: Option<String>,
    pub created_epoch_seconds: u64,
    pub architecture: wcleaner_tracing::TraceArchitecture,
    pub record_count: usize,
    pub automatic_records: usize,
    pub review_records: usize,
    pub blocked_records: usize,
    pub has_icon: bool,
}

#[derive(Clone, Debug)]
pub struct TraceLibrary {
    root: PathBuf,
}

#[derive(Debug, Error)]
pub enum TraceLibraryError {
    #[error("invalid trace archive: {0}")]
    InvalidArchive(String),
    #[error("trace log `{0}` already exists with different content")]
    ImmutableConflict(String),
    #[error("trace log `{0}` was not found")]
    NotFound(String),
    #[error(transparent)]
    Json(#[from] serde_json::Error),
    #[error(transparent)]
    Io(#[from] std::io::Error),
    #[error(transparent)]
    Zip(#[from] zip::result::ZipError),
}

impl TraceLibrary {
    pub fn new(root: impl Into<PathBuf>) -> Self {
        Self { root: root.into() }
    }

    pub fn import_archive(&self, bytes: &[u8]) -> Result<TraceLogSummary, TraceLibraryError> {
        let log = decode_trace_log(bytes)?;
        self.import_validated_log(&log, bytes)
    }

    pub fn install_log(&self, log: &TraceLog) -> Result<TraceLogSummary, TraceLibraryError> {
        let bytes = encode_trace_log(log)?;
        self.import_validated_log(log, &bytes)
    }

    fn import_validated_log(
        &self,
        log: &TraceLog,
        bytes: &[u8],
    ) -> Result<TraceLogSummary, TraceLibraryError> {
        if bytes.len() as u64 > MAX_TRACE_ARCHIVE_BYTES {
            return Err(TraceLibraryError::InvalidArchive(format!(
                "archive exceeds {} bytes",
                MAX_TRACE_ARCHIVE_BYTES
            )));
        }
        if let Some(icon) = &log.icon {
            validate_log_icon(icon)?;
        }
        let summary = summary(log);
        let path = self.log_path(&log.log_id)?;
        if path.exists() {
            let existing_bytes = read_file_bounded(&path)?;
            let existing = decode_trace_log(&existing_bytes)?;
            if existing != *log {
                return Err(TraceLibraryError::ImmutableConflict(summary.log_id));
            }
            self.update_summary_index(&path, &existing_bytes, &summary);
            return Ok(summary);
        }
        write_bytes(&path, bytes)?;
        self.update_summary_index(&path, bytes, &summary);
        Ok(summary)
    }

    pub fn list(&self) -> Result<Vec<TraceLogSummary>, TraceLibraryError> {
        let mut summaries = Vec::new();
        if !self.root.exists() {
            return Ok(summaries);
        }
        let mut index_dirty = false;
        let index = match self.load_summary_index() {
            SummaryIndexState::Valid(index) => index,
            SummaryIndexState::Missing | SummaryIndexState::Corrupt => {
                index_dirty = true;
                TraceSummaryIndex::empty()
            }
        };
        let mut paths = Vec::new();
        for entry in std::fs::read_dir(&self.root)? {
            let path = entry?.path();
            if path
                .file_name()
                .and_then(|name| name.to_str())
                .is_some_and(|name| name.ends_with(TRACE_LOG_EXTENSION))
            {
                paths.push(path);
            }
        }
        paths.sort();
        let mut next_entries = BTreeMap::new();
        for path in paths {
            let file_name = path
                .file_name()
                .and_then(|name| name.to_str())
                .expect("archive path has a UTF-8 file name")
                .to_string();
            let bytes = read_file_bounded(&path)?;
            let source_len = bytes.len() as u64;
            let source_sha256 = sha256_hex(&bytes);
            let summary = match index.entries.get(&file_name) {
                Some(entry)
                    if entry.source_len == source_len && entry.source_sha256 == source_sha256 =>
                {
                    entry.summary.clone()
                }
                _ => {
                    index_dirty = true;
                    decode_trace_log_summary(&bytes)?
                }
            };
            next_entries.insert(
                file_name,
                TraceSummaryIndexEntry {
                    source_len,
                    source_sha256,
                    summary: summary.clone(),
                },
            );
            summaries.push(summary);
        }
        summaries.sort_by(|left, right| {
            left.display_name
                .cmp(&right.display_name)
                .then_with(|| left.log_id.cmp(&right.log_id))
        });
        let rebuilt = TraceSummaryIndex {
            schema_version: TRACE_SUMMARY_INDEX_SCHEMA_VERSION,
            entries: next_entries,
        };
        if index_dirty || rebuilt != index {
            let _ = self.write_summary_index(&rebuilt);
        }
        Ok(summaries)
    }

    pub fn search(&self, text: &str) -> Result<Vec<TraceLogSummary>, TraceLibraryError> {
        let needle = text.trim().to_lowercase();
        Ok(self
            .list()?
            .into_iter()
            .filter(|log| {
                needle.is_empty()
                    || log.log_id.to_lowercase().contains(&needle)
                    || log.display_name.to_lowercase().contains(&needle)
                    || log
                        .product_id
                        .as_deref()
                        .unwrap_or_default()
                        .to_lowercase()
                        .contains(&needle)
                    || log
                        .version
                        .as_deref()
                        .unwrap_or_default()
                        .to_lowercase()
                        .contains(&needle)
            })
            .collect())
    }

    pub fn rename(
        &self,
        log_id: &str,
        display_name: &str,
    ) -> Result<TraceLogSummary, TraceLibraryError> {
        if display_name.trim().is_empty() || display_name.len() > 256 {
            return Err(TraceLibraryError::InvalidArchive(
                "display name must be non-empty and at most 256 characters".into(),
            ));
        }
        let mut log = self.read_log(log_id)?;
        log.display_name = display_name.into();
        let bytes = encode_trace_log(&log)?;
        let path = self.log_path(log_id)?;
        write_bytes(&path, &bytes)?;
        let summary = summary(&log);
        self.update_summary_index(&path, &bytes, &summary);
        Ok(summary)
    }

    pub fn set_icon(
        &self,
        log_id: &str,
        format: TraceIconFormat,
        bytes: &[u8],
    ) -> Result<TraceLogSummary, TraceLibraryError> {
        validate_icon_bytes(format, bytes)?;
        let mut log = self.read_log(log_id)?;
        log.icon = Some(TraceLogIcon {
            format,
            data_base64: base64::engine::general_purpose::STANDARD.encode(bytes),
        });
        let encoded = encode_trace_log(&log)?;
        let path = self.log_path(log_id)?;
        write_bytes(&path, &encoded)?;
        let summary = summary(&log);
        self.update_summary_index(&path, &encoded, &summary);
        Ok(summary)
    }

    pub fn clear_icon(&self, log_id: &str) -> Result<TraceLogSummary, TraceLibraryError> {
        let mut log = self.read_log(log_id)?;
        log.icon = None;
        let encoded = encode_trace_log(&log)?;
        let path = self.log_path(log_id)?;
        write_bytes(&path, &encoded)?;
        let summary = summary(&log);
        self.update_summary_index(&path, &encoded, &summary);
        Ok(summary)
    }

    pub fn delete(&self, log_id: &str) -> Result<bool, TraceLibraryError> {
        let path = self.log_path(log_id)?;
        if !path.exists() {
            return Ok(false);
        }
        std::fs::remove_file(&path)?;
        self.remove_summary_index_entry(&path);
        Ok(true)
    }

    pub fn export_archive(&self, log_id: &str) -> Result<Vec<u8>, TraceLibraryError> {
        encode_trace_log(&self.read_log(log_id)?)
    }

    pub fn export_zip_archive(&self, log_id: &str) -> Result<Vec<u8>, TraceLibraryError> {
        encode_zip_trace_log(&self.read_log(log_id)?)
    }

    pub fn import_zip_archive(&self, bytes: &[u8]) -> Result<TraceLogSummary, TraceLibraryError> {
        let log = decode_zip_trace_log(bytes)?;
        let canonical = encode_validated_trace_log(&log)?;
        self.import_validated_log(&log, &canonical)
    }

    pub fn export_text(&self, log_id: &str) -> Result<String, TraceLibraryError> {
        use std::fmt::Write as _;
        let log = self.read_log(log_id)?;
        let mut output = format!(
            "WCleaner trace log\nLog: {}\nName: {}\nVersion: {}\nCreated: {}\nRecords: {}\n\n",
            log.log_id,
            log.display_name,
            log.version.as_deref().unwrap_or("unknown"),
            log.created_epoch_seconds,
            log.normalized_trace.records.len()
        );
        for record in &log.normalized_trace.records {
            let _ = writeln!(
                output,
                "#{}\t{:?}\t{:?}\t{}",
                record.sequence,
                record.operation,
                record.target,
                disposition_text(record.disposition)
            );
        }
        Ok(output)
    }

    pub fn export_html(&self, log_id: &str) -> Result<String, TraceLibraryError> {
        use std::fmt::Write as _;
        let log = self.read_log(log_id)?;
        let mut rows = String::new();
        for record in &log.normalized_trace.records {
            let _ = write!(rows, "<tr><td>{}</td><td>", record.sequence);
            let _ = write!(HtmlEscapeWriter(&mut rows), "{:?}", record.operation);
            let _ = write!(rows, "</td><td>");
            let _ = write!(HtmlEscapeWriter(&mut rows), "{:?}", record.target);
            let _ = writeln!(
                rows,
                "</td><td>{}</td></tr>",
                disposition_text(record.disposition)
            );
        }
        let mut output = String::from("<!doctype html><meta charset=\"utf-8\"><title>");
        push_escaped_html(&mut output, &log.display_name);
        output.push_str("</title><h1>");
        push_escaped_html(&mut output, &log.display_name);
        output.push_str("</h1><p>Log ");
        push_escaped_html(&mut output, &log.log_id);
        let _ = write!(
            output,
            " · {} records</p><table><thead><tr><th>Sequence</th><th>Operation</th><th>Target</th><th>Disposition</th></tr></thead><tbody>{}</tbody></table>",
            log.normalized_trace.records.len(),
            rows
        );
        Ok(output)
    }

    fn read_log(&self, log_id: &str) -> Result<TraceLog, TraceLibraryError> {
        let path = self.log_path(log_id)?;
        if !path.exists() {
            return Err(TraceLibraryError::NotFound(log_id.into()));
        }
        decode_trace_log(&read_file_bounded(&path)?)
    }

    fn log_path(&self, log_id: &str) -> Result<PathBuf, TraceLibraryError> {
        validate_log_id(log_id)?;
        Ok(self.root.join(format!("{log_id}.{TRACE_LOG_EXTENSION}")))
    }

    fn load_summary_index(&self) -> SummaryIndexState {
        let path = self.root.join(TRACE_SUMMARY_INDEX_FILE);
        let metadata = match std::fs::metadata(&path) {
            Ok(metadata) => metadata,
            Err(error) if error.kind() == std::io::ErrorKind::NotFound => {
                return SummaryIndexState::Missing;
            }
            Err(_) => return SummaryIndexState::Corrupt,
        };
        if metadata.len() > MAX_TRACE_SUMMARY_INDEX_BYTES {
            return SummaryIndexState::Corrupt;
        }
        let bytes = match std::fs::read(&path) {
            Ok(bytes) => bytes,
            Err(error) if error.kind() == std::io::ErrorKind::NotFound => {
                return SummaryIndexState::Missing;
            }
            Err(_) => return SummaryIndexState::Corrupt,
        };
        if bytes.len() as u64 > MAX_TRACE_SUMMARY_INDEX_BYTES {
            return SummaryIndexState::Corrupt;
        }
        match serde_json::from_slice::<TraceSummaryIndex>(&bytes) {
            Ok(index) if valid_summary_index(&index) => SummaryIndexState::Valid(index),
            _ => SummaryIndexState::Corrupt,
        }
    }

    fn write_summary_index(&self, index: &TraceSummaryIndex) -> Result<(), TraceLibraryError> {
        let bytes = serde_json::to_vec_pretty(index)?;
        if bytes.len() as u64 > MAX_TRACE_SUMMARY_INDEX_BYTES {
            return Err(TraceLibraryError::InvalidArchive(format!(
                "summary index exceeds {MAX_TRACE_SUMMARY_INDEX_BYTES} bytes"
            )));
        }
        write_bytes(&self.root.join(TRACE_SUMMARY_INDEX_FILE), &bytes)
    }

    fn update_summary_index(&self, path: &Path, bytes: &[u8], summary: &TraceLogSummary) {
        let Some(file_name) = path.file_name().and_then(|name| name.to_str()) else {
            return;
        };
        let mut index = match self.load_summary_index() {
            SummaryIndexState::Valid(index) => index,
            SummaryIndexState::Missing | SummaryIndexState::Corrupt => TraceSummaryIndex::empty(),
        };
        index.entries.insert(
            file_name.to_string(),
            TraceSummaryIndexEntry {
                source_len: bytes.len() as u64,
                source_sha256: sha256_hex(bytes),
                summary: summary.clone(),
            },
        );
        let _ = self.write_summary_index(&index);
    }

    fn remove_summary_index_entry(&self, path: &Path) {
        let Some(file_name) = path.file_name().and_then(|name| name.to_str()) else {
            return;
        };
        let SummaryIndexState::Valid(mut index) = self.load_summary_index() else {
            return;
        };
        if index.entries.remove(file_name).is_some() {
            let _ = self.write_summary_index(&index);
        }
    }
}

pub fn encode_trace_log(log: &TraceLog) -> Result<Vec<u8>, TraceLibraryError> {
    validate_trace_log(log)?;
    encode_validated_trace_log(log)
}

fn encode_validated_trace_log(log: &TraceLog) -> Result<Vec<u8>, TraceLibraryError> {
    let bytes = serde_json::to_vec_pretty(log)?;
    if bytes.len() as u64 > MAX_TRACE_ARCHIVE_BYTES {
        return Err(TraceLibraryError::InvalidArchive(format!(
            "archive exceeds {} bytes",
            MAX_TRACE_ARCHIVE_BYTES
        )));
    }
    Ok(bytes)
}

pub fn decode_trace_log(bytes: &[u8]) -> Result<TraceLog, TraceLibraryError> {
    if bytes.len() as u64 > MAX_TRACE_ARCHIVE_BYTES {
        return Err(TraceLibraryError::InvalidArchive(format!(
            "archive exceeds {} bytes",
            MAX_TRACE_ARCHIVE_BYTES
        )));
    }
    let mut log: TraceLog = serde_json::from_slice(bytes)?;
    migrate_legacy_capture_incomplete_dispositions(&mut log.normalized_trace);
    validate_trace_log(&log)?;
    Ok(log)
}

// The initial WC-53 implementation marked capture-level incompleteness as
// Blocked. That proved too strong: lost events reduce coverage but do not
// invalidate accurately captured records. Archives written by that pre-release
// contract have an unambiguous legacy shape, so decode migrates them in memory
// to the current reviewable contract. Record-level incompleteness remains
// blocked because the record itself is unreliable.
fn migrate_legacy_capture_incomplete_dispositions(trace: &mut NormalizedTrace) {
    let mut migrated = false;
    for record in &mut trace.records {
        if record.disposition == ReplayDisposition::Blocked
            && record
                .review_reasons
                .contains(&wcleaner_tracing::ReviewReason::CaptureIncomplete)
            && !record
                .review_reasons
                .contains(&wcleaner_tracing::ReviewReason::RecordIncomplete)
        {
            record.disposition = ReplayDisposition::RequiresReview;
            migrated = true;
        }
    }
    if migrated {
        let mut replay = wcleaner_tracing::ReplaySummary::default();
        for record in &trace.records {
            match record.disposition {
                ReplayDisposition::Automatic => replay.automatic += 1,
                ReplayDisposition::RequiresReview => replay.requires_review += 1,
                ReplayDisposition::Blocked => replay.blocked += 1,
            }
        }
        replay.can_auto_apply =
            !trace.records.is_empty() && replay.requires_review == 0 && replay.blocked == 0;
        trace.replay = replay;
    }
}

#[derive(Serialize)]
struct TraceLogWithoutIcon<'a> {
    schema_version: u32,
    log_id: &'a str,
    display_name: &'a str,
    product_id: Option<&'a str>,
    version: Option<&'a str>,
    created_epoch_seconds: u64,
    normalized_trace: &'a NormalizedTrace,
}

pub fn encode_zip_trace_log(log: &TraceLog) -> Result<Vec<u8>, TraceLibraryError> {
    validate_trace_log(log)?;
    let icon = log.icon.as_ref();
    let trace_json = serde_json::to_vec_pretty(&TraceLogWithoutIcon {
        schema_version: log.schema_version,
        log_id: &log.log_id,
        display_name: &log.display_name,
        product_id: log.product_id.as_deref(),
        version: log.version.as_deref(),
        created_epoch_seconds: log.created_epoch_seconds,
        normalized_trace: &log.normalized_trace,
    })?;
    let icon_file = icon.as_ref().map(|icon| match icon.format {
        TraceIconFormat::Png => "icon.png",
        TraceIconFormat::Ico => "icon.ico",
    });
    let icon_bytes = icon
        .as_ref()
        .map(|icon| {
            base64::engine::general_purpose::STANDARD
                .decode(&icon.data_base64)
                .map_err(|_| {
                    TraceLibraryError::InvalidArchive("trace icon is not valid base64".into())
                })
        })
        .transpose()?;
    let manifest = serde_json::to_vec_pretty(&TraceZipManifest {
        schema_version: TRACE_ZIP_SCHEMA_VERSION,
        trace_file: "trace.json".into(),
        icon_file: icon_file.map(str::to_string),
    })?;
    let uncompressed_size = manifest.len() as u64
        + trace_json.len() as u64
        + icon_bytes.as_ref().map_or(0, |bytes| bytes.len() as u64);
    if uncompressed_size > MAX_TRACE_ARCHIVE_BYTES {
        return Err(TraceLibraryError::InvalidArchive(format!(
            "zip archive uncompressed content exceeds {} bytes",
            MAX_TRACE_ARCHIVE_BYTES
        )));
    }

    let mut writer = zip::ZipWriter::new(Cursor::new(Vec::new()));
    let options = zip::write::SimpleFileOptions::default()
        .compression_method(zip::CompressionMethod::Deflated);
    writer.start_file("manifest.json", options)?;
    writer.write_all(&manifest)?;
    writer.start_file("trace.json", options)?;
    writer.write_all(&trace_json)?;
    if let (Some(icon_file), Some(icon_bytes)) = (icon_file, icon_bytes) {
        writer.start_file(icon_file, options)?;
        writer.write_all(&icon_bytes)?;
    }
    let bytes = writer.finish()?.into_inner();
    if bytes.len() as u64 > MAX_TRACE_ARCHIVE_BYTES {
        return Err(TraceLibraryError::InvalidArchive(format!(
            "zip archive exceeds {} bytes",
            MAX_TRACE_ARCHIVE_BYTES
        )));
    }
    Ok(bytes)
}

pub fn decode_zip_trace_log(bytes: &[u8]) -> Result<TraceLog, TraceLibraryError> {
    if bytes.len() as u64 > MAX_TRACE_ARCHIVE_BYTES {
        return Err(TraceLibraryError::InvalidArchive(format!(
            "zip archive exceeds {} bytes",
            MAX_TRACE_ARCHIVE_BYTES
        )));
    }
    let mut archive = zip::ZipArchive::new(Cursor::new(bytes))?;
    if archive.len() > 3 {
        return Err(TraceLibraryError::InvalidArchive(
            "zip archive contains too many files".into(),
        ));
    }
    let mut entries = std::collections::BTreeMap::new();
    let mut uncompressed_size = 0u64;
    let mut actual_uncompressed_size = 0u64;
    for index in 0..archive.len() {
        let file = archive.by_index(index)?;
        let name = file.name()?.to_string();
        if !matches!(
            name.as_str(),
            "manifest.json" | "trace.json" | "icon.png" | "icon.ico"
        ) {
            return Err(TraceLibraryError::InvalidArchive(
                "zip archive contains an unexpected file".into(),
            ));
        }
        uncompressed_size = uncompressed_size.saturating_add(file.size());
        if uncompressed_size > MAX_TRACE_ARCHIVE_BYTES {
            return Err(TraceLibraryError::InvalidArchive(format!(
                "zip archive uncompressed content exceeds {} bytes",
                MAX_TRACE_ARCHIVE_BYTES
            )));
        }
        let mut contents = Vec::new();
        file.take(MAX_TRACE_ARCHIVE_BYTES + 1)
            .read_to_end(&mut contents)?;
        actual_uncompressed_size = actual_uncompressed_size.saturating_add(contents.len() as u64);
        if actual_uncompressed_size > MAX_TRACE_ARCHIVE_BYTES {
            return Err(TraceLibraryError::InvalidArchive(format!(
                "zip archive uncompressed content exceeds {} bytes",
                MAX_TRACE_ARCHIVE_BYTES
            )));
        }
        if entries.insert(name, contents).is_some() {
            return Err(TraceLibraryError::InvalidArchive(
                "zip archive contains duplicate files".into(),
            ));
        }
    }
    let manifest_bytes = entries.remove("manifest.json").ok_or_else(|| {
        TraceLibraryError::InvalidArchive("zip archive is missing manifest.json".into())
    })?;
    let trace_bytes = entries.remove("trace.json").ok_or_else(|| {
        TraceLibraryError::InvalidArchive("zip archive is missing trace.json".into())
    })?;
    let manifest: TraceZipManifest = serde_json::from_slice(&manifest_bytes)?;
    if manifest.schema_version != TRACE_ZIP_SCHEMA_VERSION || manifest.trace_file != "trace.json" {
        return Err(TraceLibraryError::InvalidArchive(
            "unsupported zip trace archive manifest".into(),
        ));
    }
    let expected_entries = usize::from(manifest.icon_file.is_some());
    if entries.len() != expected_entries {
        return Err(TraceLibraryError::InvalidArchive(
            "zip archive files do not match its manifest".into(),
        ));
    }
    let mut log = decode_trace_log(&trace_bytes)?;
    if log.icon.is_some() {
        return Err(TraceLibraryError::InvalidArchive(
            "zip trace.json must not embed an icon".into(),
        ));
    }
    if let Some(icon_file) = manifest.icon_file {
        let format = match icon_file.as_str() {
            "icon.png" => TraceIconFormat::Png,
            "icon.ico" => TraceIconFormat::Ico,
            _ => {
                return Err(TraceLibraryError::InvalidArchive(
                    "zip archive uses an unsupported icon file".into(),
                ));
            }
        };
        let icon_bytes = entries.remove(&icon_file).ok_or_else(|| {
            TraceLibraryError::InvalidArchive(
                "zip archive is missing its manifest icon file".into(),
            )
        })?;
        validate_icon_bytes(format, &icon_bytes)?;
        log.icon = Some(TraceLogIcon {
            format,
            data_base64: base64::engine::general_purpose::STANDARD.encode(icon_bytes),
        });
    }
    validate_trace_log(&log)?;
    Ok(log)
}

pub fn validate_trace_log(log: &TraceLog) -> Result<(), TraceLibraryError> {
    let invalid = |detail: &str| TraceLibraryError::InvalidArchive(detail.into());
    if log.schema_version != TRACE_LOG_SCHEMA_VERSION {
        return Err(invalid("unsupported trace log schema"));
    }
    validate_log_id(&log.log_id)?;
    if log.display_name.trim().is_empty() || log.display_name.len() > 256 {
        return Err(invalid(
            "display name must be non-empty and at most 256 characters",
        ));
    }
    let trace = &log.normalized_trace;
    validate_normalized_trace(trace, MAX_TRACE_RECORDS)
        .map_err(|error| invalid(&error.to_string()))?;
    if let Some(icon) = &log.icon {
        validate_log_icon(icon)?;
    }
    if contains_unredacted_identity_text(&log.log_id)
        || contains_unredacted_identity_text(&log.display_name)
        || log
            .product_id
            .as_deref()
            .is_some_and(contains_unredacted_identity_text)
        || log
            .version
            .as_deref()
            .is_some_and(contains_unredacted_identity_text)
        || log
            .icon
            .as_ref()
            .is_some_and(|icon| contains_unredacted_identity_text(&icon.data_base64))
    {
        return Err(invalid(
            "archive contains potential unredacted user or machine identity",
        ));
    }
    Ok(())
}

fn validate_log_icon(icon: &TraceLogIcon) -> Result<(), TraceLibraryError> {
    let bytes = base64::engine::general_purpose::STANDARD
        .decode(&icon.data_base64)
        .map_err(|_| TraceLibraryError::InvalidArchive("trace icon is not valid base64".into()))?;
    validate_icon_bytes(icon.format, &bytes)
}

#[derive(Deserialize)]
struct TraceLogSummaryHeader {
    schema_version: u32,
    log_id: String,
    display_name: String,
    #[serde(default)]
    product_id: Option<String>,
    #[serde(default)]
    version: Option<String>,
    created_epoch_seconds: u64,
    #[serde(default)]
    icon: Option<serde::de::IgnoredAny>,
    normalized_trace: NormalizedTraceSummaryHeader,
}

#[derive(Deserialize)]
struct NormalizedTraceSummaryHeader {
    schema_version: u32,
    architecture: wcleaner_tracing::TraceArchitecture,
    replay: wcleaner_tracing::ReplaySummary,
    records: RecordCount,
}

struct RecordCount(usize);

impl<'de> Deserialize<'de> for RecordCount {
    fn deserialize<D>(deserializer: D) -> Result<Self, D::Error>
    where
        D: serde::Deserializer<'de>,
    {
        struct RecordCountVisitor;
        impl<'de> serde::de::Visitor<'de> for RecordCountVisitor {
            type Value = RecordCount;

            fn expecting(&self, formatter: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
                formatter.write_str("a sequence of normalized trace records")
            }

            fn visit_seq<A>(self, mut sequence: A) -> Result<Self::Value, A::Error>
            where
                A: serde::de::SeqAccess<'de>,
            {
                let mut count = 0usize;
                while sequence.next_element::<serde::de::IgnoredAny>()?.is_some() {
                    count += 1;
                }
                Ok(RecordCount(count))
            }
        }
        deserializer.deserialize_seq(RecordCountVisitor)
    }
}

fn decode_trace_log_summary(bytes: &[u8]) -> Result<TraceLogSummary, TraceLibraryError> {
    if bytes.len() as u64 > MAX_TRACE_ARCHIVE_BYTES {
        return Err(TraceLibraryError::InvalidArchive(format!(
            "archive exceeds {} bytes",
            MAX_TRACE_ARCHIVE_BYTES
        )));
    }
    let header: TraceLogSummaryHeader = serde_json::from_slice(bytes)?;
    if header.schema_version != TRACE_LOG_SCHEMA_VERSION {
        return Err(TraceLibraryError::InvalidArchive(
            "unsupported trace log schema".into(),
        ));
    }
    validate_log_id(&header.log_id)?;
    if header.display_name.trim().is_empty() || header.display_name.len() > 256 {
        return Err(TraceLibraryError::InvalidArchive(
            "display name must be non-empty and at most 256 characters".into(),
        ));
    }
    if header.normalized_trace.schema_version != wcleaner_tracing::TRACE_SCHEMA_VERSION {
        return Err(TraceLibraryError::InvalidArchive(
            "unsupported normalized trace schema".into(),
        ));
    }
    let record_count = header.normalized_trace.records.0;
    let replay = header.normalized_trace.replay;
    if replay
        .automatic
        .saturating_add(replay.requires_review)
        .saturating_add(replay.blocked)
        != record_count
    {
        return Err(TraceLibraryError::InvalidArchive(
            "normalized replay summary does not match records".into(),
        ));
    }
    Ok(TraceLogSummary {
        log_id: header.log_id,
        display_name: header.display_name,
        product_id: header.product_id,
        version: header.version,
        created_epoch_seconds: header.created_epoch_seconds,
        architecture: header.normalized_trace.architecture,
        record_count,
        automatic_records: replay.automatic,
        review_records: replay.requires_review,
        blocked_records: replay.blocked,
        has_icon: header.icon.is_some(),
    })
}

fn validate_icon_bytes(format: TraceIconFormat, bytes: &[u8]) -> Result<(), TraceLibraryError> {
    let valid_magic = match format {
        TraceIconFormat::Png => bytes.starts_with(b"\x89PNG\r\n\x1a\n"),
        TraceIconFormat::Ico => bytes.starts_with(&[0, 0, 1, 0]),
    };
    if bytes.is_empty() || bytes.len() > MAX_TRACE_ICON_BYTES || !valid_magic {
        return Err(TraceLibraryError::InvalidArchive(
            "trace icon must be a non-empty PNG or ICO image of at most 256 KiB".into(),
        ));
    }
    Ok(())
}

pub fn validate_log_id(log_id: &str) -> Result<(), TraceLibraryError> {
    if log_id.len() > 128
        || log_id.trim().is_empty()
        || log_id.starts_with('.')
        || !log_id.chars().all(|character| {
            character.is_ascii_alphanumeric() || matches!(character, '-' | '_' | '.')
        })
    {
        return Err(TraceLibraryError::InvalidArchive(
            "log id must be 1-128 ASCII alphanumeric, dash, underscore, or dot characters and must not start with a dot".into(),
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

fn sha256_hex(bytes: &[u8]) -> String {
    let digest = Sha256::digest(bytes);
    const HEX: &[u8; 16] = b"0123456789abcdef";
    let mut encoded = String::with_capacity(digest.len() * 2);
    for byte in digest {
        encoded.push(HEX[(byte >> 4) as usize] as char);
        encoded.push(HEX[(byte & 0x0f) as usize] as char);
    }
    encoded
}

fn valid_summary_index(index: &TraceSummaryIndex) -> bool {
    index.schema_version == TRACE_SUMMARY_INDEX_SCHEMA_VERSION
        && index.entries.iter().all(|(file_name, entry)| {
            !file_name.is_empty()
                && file_name.ends_with(TRACE_LOG_EXTENSION)
                && entry.source_len <= MAX_TRACE_ARCHIVE_BYTES
                && entry.source_sha256.len() == 64
                && entry
                    .source_sha256
                    .bytes()
                    .all(|byte| byte.is_ascii_digit() || (b'a'..=b'f').contains(&byte))
                && valid_summary(&entry.summary)
        })
}

fn valid_summary(summary: &TraceLogSummary) -> bool {
    validate_log_id(&summary.log_id).is_ok()
        && !summary.display_name.trim().is_empty()
        && summary.display_name.len() <= 256
        && summary.record_count <= MAX_TRACE_RECORDS
        && summary.automatic_records <= summary.record_count
        && summary.review_records <= summary.record_count
        && summary.blocked_records <= summary.record_count
        && summary
            .automatic_records
            .saturating_add(summary.review_records)
            .saturating_add(summary.blocked_records)
            == summary.record_count
}

fn read_file_bounded(path: &Path) -> std::io::Result<Vec<u8>> {
    let file = std::fs::File::open(path)?;
    let mut bytes = Vec::new();
    file.take(MAX_TRACE_ARCHIVE_BYTES + 1)
        .read_to_end(&mut bytes)?;
    Ok(bytes)
}

fn write_bytes(path: &Path, bytes: &[u8]) -> Result<(), TraceLibraryError> {
    if let Some(parent) = path.parent() {
        std::fs::create_dir_all(parent)?;
    }
    let file_name = path
        .file_name()
        .and_then(|name| name.to_str())
        .unwrap_or("trace-log");
    let temporary = path.with_file_name(format!("{file_name}.tmp-{}", std::process::id()));
    write_durable_file(&temporary, bytes)?;
    match replace_temporary_file(&temporary, path) {
        Ok(()) => {
            sync_parent_directory(path)?;
            Ok(())
        }
        Err(error) => {
            let _ = std::fs::remove_file(&temporary);
            Err(error.into())
        }
    }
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

fn summary(log: &TraceLog) -> TraceLogSummary {
    TraceLogSummary {
        log_id: log.log_id.clone(),
        display_name: log.display_name.clone(),
        product_id: log.product_id.clone(),
        version: log.version.clone(),
        created_epoch_seconds: log.created_epoch_seconds,
        architecture: log.normalized_trace.architecture.clone(),
        record_count: log.normalized_trace.records.len(),
        automatic_records: log.normalized_trace.replay.automatic,
        review_records: log.normalized_trace.replay.requires_review,
        blocked_records: log.normalized_trace.replay.blocked,
        has_icon: log.icon.is_some(),
    }
}

fn disposition_text(disposition: ReplayDisposition) -> &'static str {
    match disposition {
        ReplayDisposition::Automatic => "automatic",
        ReplayDisposition::RequiresReview => "requires-review",
        ReplayDisposition::Blocked => "blocked",
    }
}

fn push_escaped_html_char(output: &mut String, character: char) {
    match character {
        '&' => output.push_str("&amp;"),
        '<' => output.push_str("&lt;"),
        '>' => output.push_str("&gt;"),
        '"' => output.push_str("&quot;"),
        '\'' => output.push_str("&#39;"),
        other => output.push(other),
    }
}

fn push_escaped_html(output: &mut String, text: &str) {
    for character in text.chars() {
        push_escaped_html_char(output, character);
    }
}

struct HtmlEscapeWriter<'a>(&'a mut String);

impl std::fmt::Write for HtmlEscapeWriter<'_> {
    fn write_str(&mut self, text: &str) -> std::fmt::Result {
        push_escaped_html(self.0, text);
        Ok(())
    }
}

#[cfg(test)]
mod tests {
    use tempfile::tempdir;
    use wcleaner_core::{Confidence, RegistryView};
    use wcleaner_tracing::{
        CaptureCompleteness, NormalizedOperation, NormalizedTarget, NormalizedTraceRecord,
        PathScopeMapping, ReplaySummary, ScopedPath, TRACE_SCHEMA_VERSION, TraceArchitecture,
        TraceBeforeState, TraceCapture, TraceOperation, TraceOs, TracePathScope, TraceRecord,
        TraceTarget,
    };

    use super::*;

    fn log() -> TraceLog {
        TraceLog {
            schema_version: TRACE_LOG_SCHEMA_VERSION,
            log_id: "contoso-widget-1".into(),
            display_name: "Contoso Widget".into(),
            product_id: Some("contoso-widget".into()),
            version: Some("1.0".into()),
            created_epoch_seconds: 100,
            icon: None,
            normalized_trace: NormalizedTrace {
                schema_version: TRACE_SCHEMA_VERSION,
                trace_id: "trace-contoso-widget-1".into(),
                architecture: TraceArchitecture::X64,
                os: TraceOs {
                    product: "Windows".into(),
                    version: "10.0".into(),
                    build: 20348,
                },
                records: vec![NormalizedTraceRecord {
                    sequence: 1,
                    operation: NormalizedOperation::Create,
                    target: NormalizedTarget::RegistryKey {
                        key_path: "HKCU\\Software\\Contoso\\Widget".into(),
                        view: RegistryView::X64,
                    },
                    before_state: Some(TraceBeforeState::Absent),
                    ownership_confidence: Confidence::High,
                    shared_resource: false,
                    metadata: Default::default(),
                    disposition: ReplayDisposition::Automatic,
                    review_reasons: Vec::new(),
                }],
                replay: ReplaySummary {
                    automatic: 1,
                    requires_review: 0,
                    blocked: 0,
                    can_auto_apply: true,
                },
            },
        }
    }

    #[test]
    fn normalized_capture_archive_round_trip_preserves_review_contract() {
        let hash = "a".repeat(64);
        let capture = TraceCapture {
            schema_version: TRACE_SCHEMA_VERSION,
            trace_id: "trace-roundtrip-contract".into(),
            architecture: TraceArchitecture::X64,
            os: TraceOs {
                product: "Windows".into(),
                version: "10.0".into(),
                build: 20348,
            },
            completeness: CaptureCompleteness::Complete,
            path_scopes: vec![PathScopeMapping {
                placeholder: "<PROGRAMFILES>".into(),
                root: r"C:\Program Files".into(),
                scope: TracePathScope::ProgramFiles,
            }],
            user_sid: None,
            records: vec![
                TraceRecord {
                    sequence: 1,
                    operation: TraceOperation::Create,
                    target: TraceTarget::File {
                        path: r"C:\Program Files\Fixture\app.exe".into(),
                        is_dir: false,
                    },
                    before_state: Some(TraceBeforeState::Absent),
                    ownership_confidence: Confidence::High,
                    shared_resource: false,
                    complete: true,
                    metadata: [
                        ("post_capture_file_sha256".to_string(), hash),
                        (
                            "attribution_image_path".to_string(),
                            r"\Device\HarddiskVolume3\Fixture\installer.exe".into(),
                        ),
                    ]
                    .into_iter()
                    .collect(),
                },
                TraceRecord {
                    sequence: 2,
                    operation: TraceOperation::Modify,
                    target: TraceTarget::File {
                        path: r"C:\Program Files\Fixture\app.exe".into(),
                        is_dir: false,
                    },
                    before_state: None,
                    ownership_confidence: Confidence::Medium,
                    shared_resource: false,
                    complete: true,
                    metadata: Default::default(),
                },
                TraceRecord {
                    sequence: 3,
                    operation: TraceOperation::Create,
                    target: TraceTarget::RegistryValue {
                        key_path: r"HKCU\Software\Fixture".into(),
                        value_name: "InstallDir".into(),
                        view: RegistryView::X64,
                    },
                    before_state: Some(TraceBeforeState::Absent),
                    ownership_confidence: Confidence::Low,
                    shared_resource: true,
                    complete: true,
                    metadata: Default::default(),
                },
            ],
        };
        let normalized = wcleaner_tracing::normalize_trace(&capture).unwrap();
        wcleaner_tracing::validate_normalized_trace(&normalized, 100_000).unwrap();
        let mut archive_log = log();
        archive_log.normalized_trace = normalized;
        let encoded = encode_trace_log(&archive_log).unwrap();
        let decoded = decode_trace_log(&encoded).unwrap();
        assert_eq!(decoded, archive_log);

        let mut incomplete_capture = capture;
        incomplete_capture.completeness = CaptureCompleteness::DroppedEvents;
        let incomplete = wcleaner_tracing::normalize_trace(&incomplete_capture).unwrap();
        assert!(
            incomplete
                .records
                .iter()
                .all(|record| record.disposition == ReplayDisposition::RequiresReview)
        );
        let mut incomplete_log = log();
        incomplete_log.normalized_trace = incomplete;
        let encoded = encode_trace_log(&incomplete_log).unwrap();
        let decoded = decode_trace_log(&encoded).unwrap();
        assert_eq!(decoded, incomplete_log);
    }

    #[test]
    fn legacy_capture_incomplete_blocked_archives_decode_as_reviewable() {
        let mut value = serde_json::to_value(log()).unwrap();
        value["normalized_trace"]["records"][0]["disposition"] = serde_json::json!("Blocked");
        value["normalized_trace"]["records"][0]["review_reasons"] =
            serde_json::json!(["CaptureIncomplete"]);
        value["normalized_trace"]["replay"] = serde_json::json!({
            "automatic": 0,
            "requires_review": 0,
            "blocked": 1,
            "can_auto_apply": false,
        });
        let decoded = decode_trace_log(&serde_json::to_vec(&value).unwrap()).unwrap();
        assert_eq!(
            decoded.normalized_trace.records[0].disposition,
            ReplayDisposition::RequiresReview
        );
        assert_eq!(decoded.normalized_trace.replay.requires_review, 1);
        assert_eq!(decoded.normalized_trace.replay.blocked, 0);
    }

    #[test]
    fn legacy_record_incomplete_archives_remain_blocked() {
        let mut value = serde_json::to_value(log()).unwrap();
        value["normalized_trace"]["records"][0]["disposition"] = serde_json::json!("Blocked");
        value["normalized_trace"]["records"][0]["review_reasons"] =
            serde_json::json!(["CaptureIncomplete", "RecordIncomplete"]);
        value["normalized_trace"]["replay"] = serde_json::json!({
            "automatic": 0,
            "requires_review": 0,
            "blocked": 1,
            "can_auto_apply": false,
        });
        let decoded = decode_trace_log(&serde_json::to_vec(&value).unwrap()).unwrap();
        assert_eq!(
            decoded.normalized_trace.records[0].disposition,
            ReplayDisposition::Blocked
        );
        assert_eq!(decoded.normalized_trace.replay.blocked, 1);
    }

    #[test]
    fn normalized_nested_and_root_file_paths_are_valid_archive_data() {
        let record = |sequence, path: &str, is_dir| TraceRecord {
            sequence,
            operation: TraceOperation::Create,
            target: TraceTarget::File {
                path: path.into(),
                is_dir,
            },
            before_state: Some(TraceBeforeState::Absent),
            ownership_confidence: Confidence::High,
            shared_resource: false,
            complete: true,
            metadata: Default::default(),
        };
        let capture = TraceCapture {
            schema_version: TRACE_SCHEMA_VERSION,
            trace_id: "trace-nested-paths".into(),
            architecture: TraceArchitecture::X64,
            os: TraceOs {
                product: "Windows".into(),
                version: "10.0".into(),
                build: 20348,
            },
            completeness: CaptureCompleteness::Complete,
            path_scopes: vec![PathScopeMapping {
                placeholder: "<InstallRoot>".into(),
                root: r"C:\Program Files\Fixture".into(),
                scope: TracePathScope::ProgramFiles,
            }],
            user_sid: None,
            records: vec![
                record(1, r"C:\Program Files\Fixture", true),
                record(2, r"C:\Program Files\Fixture\bin\app.exe", false),
            ],
        };
        let normalized = wcleaner_tracing::normalize_trace(&capture).unwrap();
        let paths = normalized
            .records
            .iter()
            .map(|record| {
                let NormalizedTarget::File { path, .. } = &record.target else {
                    panic!("expected file target");
                };
                path.relative_path.as_str()
            })
            .collect::<Vec<_>>();
        assert_eq!(paths, [".", "bin/app.exe"]);

        let mut archive_log = log();
        archive_log.normalized_trace = normalized;
        let encoded = encode_trace_log(&archive_log).unwrap();
        assert_eq!(
            decode_trace_log(&encoded)
                .unwrap()
                .normalized_trace
                .records
                .len(),
            2
        );
    }

    #[test]
    fn path_like_or_empty_placeholders_are_rejected() {
        for placeholder in ["", "InstallRoot", r"<C:\Program Files>", "<nested/path>"] {
            let mut invalid = log();
            invalid.normalized_trace.records[0].target = NormalizedTarget::File {
                path: ScopedPath {
                    scope: TracePathScope::ProgramFiles,
                    placeholder: placeholder.into(),
                    relative_path: "file.txt".into(),
                },
                is_dir: false,
            };
            assert!(encode_trace_log(&invalid).is_err());
        }
    }

    #[test]
    fn library_round_trips_search_renames_exports_and_deletes_logs() {
        let directory = tempdir().unwrap();
        let library = TraceLibrary::new(directory.path());
        let installed = library.install_log(&log()).unwrap();
        assert_eq!(installed.record_count, 1);
        assert_eq!(library.list().unwrap().len(), 1);
        assert_eq!(library.search("contoso").unwrap().len(), 1);
        let renamed = library
            .rename("contoso-widget-1", "Contoso <Widget>")
            .unwrap();
        assert_eq!(renamed.display_name, "Contoso <Widget>");
        let archive = library.export_archive("contoso-widget-1").unwrap();
        assert_eq!(
            decode_trace_log(&archive).unwrap().display_name,
            "Contoso <Widget>"
        );
        assert!(
            library
                .export_text("contoso-widget-1")
                .unwrap()
                .contains("WCleaner trace log")
        );
        assert!(
            library
                .export_html("contoso-widget-1")
                .unwrap()
                .contains("Contoso &lt;Widget&gt;")
        );
        assert!(library.delete("contoso-widget-1").unwrap());
        assert!(library.list().unwrap().is_empty());
    }

    #[test]
    fn archive_round_trip_is_portable_across_profile_roots() {
        let first = tempdir().unwrap();
        let second = tempdir().unwrap();
        let first_library = TraceLibrary::new(first.path());
        let second_library = TraceLibrary::new(second.path());
        first_library.install_log(&log()).unwrap();
        let archive = first_library.export_archive("contoso-widget-1").unwrap();
        let imported = second_library.import_archive(&archive).unwrap();
        assert_eq!(imported.log_id, "contoso-widget-1");
        assert_eq!(second_library.list().unwrap()[0].record_count, 1);
    }

    #[test]
    fn malformed_oversized_and_conflicting_archives_are_rejected() {
        assert!(decode_trace_log(b"not json").is_err());
        assert!(decode_trace_log(&vec![b' '; MAX_TRACE_ARCHIVE_BYTES as usize + 1]).is_err());
        let directory = tempdir().unwrap();
        let library = TraceLibrary::new(directory.path());
        library.install_log(&log()).unwrap();
        let mut changed = log();
        changed.display_name = "Different".into();
        assert!(matches!(
            library.install_log(&changed),
            Err(TraceLibraryError::ImmutableConflict(_))
        ));
    }

    #[test]
    fn unscoped_sensitive_and_inconsistent_records_are_rejected() {
        let mut unscoped = log();
        unscoped.normalized_trace.records[0].target = NormalizedTarget::File {
            path: ScopedPath {
                scope: TracePathScope::Unmapped,
                placeholder: "<Unmapped>".into(),
                relative_path: "file.txt".into(),
            },
            is_dir: false,
        };
        assert!(encode_trace_log(&unscoped).is_err());

        let mut personal = log();
        personal.normalized_trace.records[0]
            .metadata
            .insert("operator".into(), "C:\\Users\\alice\\trace.etl".into());
        assert!(encode_trace_log(&personal).is_err());

        let mut inconsistent = log();
        inconsistent.normalized_trace.replay.automatic = 0;
        assert!(encode_trace_log(&inconsistent).is_err());
    }

    #[test]
    fn png_icons_round_trip_and_invalid_icons_are_rejected() {
        let png = [
            0x89, b'P', b'N', b'G', b'\r', b'\n', 0x1a, b'\n', 0, 0, 0, 13, b'I', b'H', b'D', b'R',
        ];
        let directory = tempdir().unwrap();
        let library = TraceLibrary::new(directory.path());
        library.install_log(&log()).unwrap();
        let summary = library
            .set_icon("contoso-widget-1", TraceIconFormat::Png, &png)
            .unwrap();
        assert!(summary.has_icon);
        let archive = library.export_archive("contoso-widget-1").unwrap();
        let decoded = decode_trace_log(&archive).unwrap();
        assert_eq!(
            base64::engine::general_purpose::STANDARD
                .decode(decoded.icon.unwrap().data_base64)
                .unwrap(),
            png
        );
        assert!(!library.clear_icon("contoso-widget-1").unwrap().has_icon);

        assert!(
            library
                .set_icon("contoso-widget-1", TraceIconFormat::Png, b"MZ")
                .is_err()
        );
        assert!(
            library
                .set_icon(
                    "contoso-widget-1",
                    TraceIconFormat::Png,
                    &vec![0u8; MAX_TRACE_ICON_BYTES + 1]
                )
                .is_err()
        );

        let mut malformed = log();
        malformed.icon = Some(TraceLogIcon {
            format: TraceIconFormat::Png,
            data_base64: "not base64".into(),
        });
        assert!(encode_trace_log(&malformed).is_err());
    }

    #[test]
    fn zip_archive_round_trips_icons_across_library_roots() {
        let png = [0x89, b'P', b'N', b'G', b'\r', b'\n', 0x1a, b'\n', 1];
        let first = tempdir().unwrap();
        let second = tempdir().unwrap();
        let first_library = TraceLibrary::new(first.path());
        let second_library = TraceLibrary::new(second.path());
        first_library.install_log(&log()).unwrap();
        first_library
            .set_icon("contoso-widget-1", TraceIconFormat::Png, &png)
            .unwrap();
        let zip_archive = first_library
            .export_zip_archive("contoso-widget-1")
            .unwrap();
        assert!(zip_archive.starts_with(b"PK"));
        let decoded = decode_zip_trace_log(&zip_archive).unwrap();
        assert!(decoded.icon.is_some());
        second_library.import_zip_archive(&zip_archive).unwrap();
        assert_eq!(
            first_library.export_archive("contoso-widget-1").unwrap(),
            second_library.export_archive("contoso-widget-1").unwrap()
        );
    }

    #[test]
    fn summary_index_rebuilds_after_corruption_and_external_replacement() {
        let directory = tempdir().unwrap();
        let library = TraceLibrary::new(directory.path());
        let installed = library.install_log(&log()).unwrap();
        let index_path = directory.path().join(TRACE_SUMMARY_INDEX_FILE);
        assert!(index_path.exists());
        let listed = library.list().unwrap();
        assert_eq!(listed, vec![installed]);

        std::fs::write(&index_path, b"not a summary index").unwrap();
        assert_eq!(library.list().unwrap(), listed);
        let rebuilt: TraceSummaryIndex =
            serde_json::from_slice(&std::fs::read(&index_path).unwrap()).unwrap();
        assert!(valid_summary_index(&rebuilt));
        assert_eq!(rebuilt.entries.len(), 1);

        let mut changed = log();
        changed.display_name = "Contoso Widget Updated".into();
        changed.created_epoch_seconds = 200;
        let archive_path = directory
            .path()
            .join(format!("contoso-widget-1.{TRACE_LOG_EXTENSION}"));
        std::fs::write(&archive_path, encode_trace_log(&changed).unwrap()).unwrap();
        let replaced = library.list().unwrap();
        assert_eq!(replaced[0].display_name, "Contoso Widget Updated");
        assert_eq!(library.search("updated").unwrap().len(), 1);

        std::fs::write(&archive_path, b"not json").unwrap();
        assert!(library.list().is_err());
    }

    #[test]
    fn hundred_log_library_lists_and_searches_from_summary_index() {
        let directory = tempdir().unwrap();
        let library = TraceLibrary::new(directory.path());
        for index in 0..100 {
            let mut entry = log();
            entry.log_id = format!("contoso-{index:03}");
            entry.display_name = format!("Contoso {index:03}");
            entry.product_id = Some(format!("product-{index:03}"));
            entry.normalized_trace.trace_id = format!("trace-contoso-{index:03}");
            let template = entry.normalized_trace.records[0].clone();
            entry.normalized_trace.records = (1..=16)
                .map(|sequence| {
                    let mut record = template.clone();
                    record.sequence = sequence;
                    record.target = NormalizedTarget::RegistryKey {
                        key_path: format!("HKCU\\Software\\Contoso\\Widget\\{sequence}"),
                        view: RegistryView::X64,
                    };
                    record
                })
                .collect();
            entry.normalized_trace.replay.automatic = 16;
            entry.normalized_trace.replay.can_auto_apply = true;
            library.install_log(&entry).unwrap();
        }
        let cold = library.list().unwrap();
        assert_eq!(cold.len(), 100);
        let warm = library.list().unwrap();
        assert_eq!(warm, cold);
        let search = library.search("contoso-042").unwrap();
        assert_eq!(search.len(), 1);
        assert_eq!(search[0].record_count, 16);
        let index: TraceSummaryIndex = serde_json::from_slice(
            &std::fs::read(directory.path().join(TRACE_SUMMARY_INDEX_FILE)).unwrap(),
        )
        .unwrap();
        assert_eq!(index.entries.len(), 100);
    }

    #[test]
    fn validated_import_paths_enforce_final_size_icon_and_immutable_id() {
        let directory = tempdir().unwrap();
        let library = TraceLibrary::new(directory.path());
        library.install_log(&log()).unwrap();

        let mut changed = log();
        changed.display_name = "Changed Widget".into();
        let changed_zip = encode_zip_trace_log(&changed).unwrap();
        assert!(matches!(
            library.import_zip_archive(&changed_zip),
            Err(TraceLibraryError::ImmutableConflict(_))
        ));

        let oversized = vec![b' '; MAX_TRACE_ARCHIVE_BYTES as usize + 1];
        assert!(matches!(
            library.import_archive(&oversized),
            Err(TraceLibraryError::InvalidArchive(_))
        ));
        assert!(library.import_zip_archive(b"not a zip").is_err());

        let mut writer = zip::ZipWriter::new(Cursor::new(Vec::new()));
        let options = zip::write::SimpleFileOptions::default()
            .compression_method(zip::CompressionMethod::Stored);
        writer.start_file("manifest.json", options).unwrap();
        writer
            .write_all(br#"{"schema_version":1,"trace_file":"trace.json","icon_file":"icon.png"}"#)
            .unwrap();
        writer.start_file("trace.json", options).unwrap();
        let mut without_icon = log();
        without_icon.log_id = "broken-icon".into();
        writer
            .write_all(&encode_trace_log(&without_icon).unwrap())
            .unwrap();
        writer.start_file("icon.png", options).unwrap();
        writer.write_all(b"not a png").unwrap();
        let bad_icon_zip = writer.finish().unwrap().into_inner();
        assert!(matches!(
            library.import_zip_archive(&bad_icon_zip),
            Err(TraceLibraryError::InvalidArchive(_))
        ));

        let summaries = library.list().unwrap();
        assert_eq!(summaries.len(), 1);
        assert_eq!(summaries[0].log_id, "contoso-widget-1");
    }

    #[test]
    fn malformed_and_unexpected_zip_archives_are_rejected() {
        assert!(decode_zip_trace_log(b"not a zip").is_err());
        let mut writer = zip::ZipWriter::new(Cursor::new(Vec::new()));
        let options = zip::write::SimpleFileOptions::default()
            .compression_method(zip::CompressionMethod::Stored);
        writer.start_file("manifest.json", options).unwrap();
        writer
            .write_all(br#"{"schema_version":1,"trace_file":"trace.json","icon_file":null}"#)
            .unwrap();
        writer.start_file("trace.json", options).unwrap();
        writer
            .write_all(&encode_trace_log(&log()).unwrap())
            .unwrap();
        writer.start_file("../evil.txt", options).unwrap();
        writer.write_all(b"evil").unwrap();
        let malicious = writer.finish().unwrap().into_inner();
        assert!(decode_zip_trace_log(&malicious).is_err());
    }
}
