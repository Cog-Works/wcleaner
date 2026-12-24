pub mod forced;
pub mod review;

use same_file::Handle;
use serde::Serialize;
use std::collections::HashSet;
use std::hash::BuildHasher;
use std::path::{Path, PathBuf};
use std::sync::{
    Arc,
    atomic::{AtomicBool, Ordering},
};
use walkdir::WalkDir;
use wcleaner_core::{
    CandidateAssessment, CandidateDisposition, CleanupTarget, Confidence, EvidenceKind,
    OwnershipEvidence, RegistryView, ScanIntensity, assess_candidate_normalized, assess_ownership,
    assess_path_normalized, normalize_exclusions, normalize_path, path_is_within_normalized,
};

#[derive(Clone, Debug, Serialize)]
pub struct FileScanRoot {
    pub path: PathBuf,
    pub evidence: Vec<OwnershipEvidence>,
    pub similar_name_only: bool,
    pub shared_dependency: bool,
}

impl FileScanRoot {
    pub fn owned_install_path(path: impl Into<PathBuf>, detail: impl Into<String>) -> Self {
        Self {
            path: path.into(),
            evidence: vec![OwnershipEvidence {
                kind: EvidenceKind::InstallPath,
                detail: detail.into(),
                confidence: Confidence::High,
            }],
            similar_name_only: false,
            shared_dependency: false,
        }
    }
}

#[derive(Clone, Debug, Serialize)]
pub struct FileScanOptions {
    pub roots: Vec<FileScanRoot>,
    pub intensity: ScanIntensity,
    pub custom_exclusions: Vec<String>,
    pub max_depth: usize,
    pub max_entries: usize,
    pub cancel_after_entries: Option<usize>,
    #[serde(skip)]
    pub cancel_requested: Option<Arc<AtomicBool>>,
}

#[derive(Clone, Debug, Serialize)]
pub struct FileCandidate {
    pub path: String,
    pub is_directory: bool,
    pub is_link: bool,
    pub logical_bytes: u64,
    pub reclaimable_bytes: u64,
    pub assessment: CandidateAssessment,
    #[serde(skip)]
    pub modified_unix_seconds: Option<u64>,
}

#[derive(Clone, Debug, Eq, PartialEq, Serialize)]
pub struct FileScanIssue {
    pub path: String,
    pub detail: String,
}

#[derive(Clone, Debug, Default, Serialize)]
pub struct FileScanReport {
    pub candidates: Vec<FileCandidate>,
    pub issues: Vec<FileScanIssue>,
    pub truncated: bool,
    pub cancelled: bool,
}

const MAX_RETAINED_FILE_HANDLES: usize = 8_192;

pub fn scan_file_roots(options: &FileScanOptions) -> FileScanReport {
    scan_file_roots_with_handle_budget(options, MAX_RETAINED_FILE_HANDLES, &|_| true)
}

/// Like [`scan_file_roots`], but opens only the files that `identify` accepts.
/// The others are still listed, with their size from the directory listing and
/// no reclaimable bytes. A large folder then costs one listing instead of one
/// open handle for each file nobody will act on.
pub fn scan_file_roots_identifying(
    options: &FileScanOptions,
    identify: &dyn Fn(&Path) -> bool,
) -> FileScanReport {
    scan_file_roots_with_handle_budget(options, MAX_RETAINED_FILE_HANDLES, identify)
}

fn scan_file_roots_with_handle_budget(
    options: &FileScanOptions,
    max_retained_handles: usize,
    identify: &dyn Fn(&Path) -> bool,
) -> FileScanReport {
    let mut report = FileScanReport::default();
    // Only the fingerprints: the paths themselves are in the report already.
    // Two paths that share one would leave the second out of the scan, never
    // the other way around.
    let fingerprints = std::hash::RandomState::new();
    let mut seen_paths = HashSet::new();
    let mut seen_files = HashSet::new();
    let mut seen_roots = HashSet::new();
    let normalized_exclusions = normalize_exclusions(&options.custom_exclusions);
    let mut visited = 0usize;
    let mut roots = options.roots.clone();
    roots.sort_by_key(|root| normalize_path(&root.path.to_string_lossy()));

    'roots: for root in roots {
        let root_path = normalize_path(&root.path.to_string_lossy());
        if !seen_roots.insert(root_path.clone()) {
            continue;
        }
        let root_metadata = match std::fs::symlink_metadata(&root.path) {
            Ok(metadata) => metadata,
            Err(error) => {
                report.issues.push(FileScanIssue {
                    path: root_path,
                    detail: format!("scan root metadata unavailable: {error}"),
                });
                continue;
            }
        };
        if is_reparse_point(&root_metadata) {
            report.issues.push(FileScanIssue {
                path: root_path,
                detail: "scan root is a link or reparse point and was not traversed".into(),
            });
            continue;
        }
        if !root.path.exists() {
            report.issues.push(FileScanIssue {
                path: root_path,
                detail: "scan root is missing or unavailable".into(),
            });
            continue;
        }
        let ownership = assess_ownership(
            &root.evidence,
            &options.intensity,
            root.similar_name_only,
            root.shared_dependency,
        );
        for item in WalkDir::new(&root.path)
            .follow_links(false)
            .max_depth(options.max_depth)
        {
            if options
                .cancel_after_entries
                .is_some_and(|limit| visited >= limit)
                || options
                    .cancel_requested
                    .as_ref()
                    .is_some_and(|cancel| cancel.load(Ordering::Acquire))
            {
                report.cancelled = true;
                break 'roots;
            }
            if visited >= options.max_entries {
                report.truncated = true;
                break 'roots;
            }
            visited += 1;
            let entry = match item {
                Ok(entry) => entry,
                Err(error) => {
                    report.issues.push(FileScanIssue {
                        path: error
                            .path()
                            .map(path_display)
                            .unwrap_or_else(|| root_path.clone()),
                        detail: format!("traversal failed: {error}"),
                    });
                    continue;
                }
            };
            let path = entry.path();
            let normalized = normalize_path(&path.to_string_lossy());
            if !seen_paths.insert(fingerprints.hash_one(&normalized)) {
                continue;
            }

            // WalkDir keeps this entry's non-following metadata from the
            // directory enumeration on Windows; re-statting the path is a
            // redundant syscall per entry.
            let metadata = match entry.metadata() {
                Ok(metadata) => metadata,
                Err(error) => {
                    report.issues.push(FileScanIssue {
                        path: normalized,
                        detail: format!("metadata unavailable: {error}"),
                    });
                    continue;
                }
            };
            let is_directory = metadata.is_dir() && !metadata.file_type().is_symlink();
            let is_link = metadata.file_type().is_symlink();
            let mut modified = metadata.modified();
            let mut logical_bytes = if metadata.is_file() {
                metadata.len()
            } else {
                0
            };
            let mut reclaimable_bytes = 0;
            if metadata.is_file() && logical_bytes != 0 && identify(path) {
                match Handle::from_path(path) {
                    Ok(handle) => {
                        // A directory listing can lag behind a file that was
                        // written recently. The open handle is exact, and a
                        // permanent deletion is bound to these values.
                        if let Ok(exact) = handle.as_file().metadata() {
                            logical_bytes = exact.len();
                            modified = exact.modified();
                        }
                        if seen_files.contains(&handle) {
                            // Another path already accounts for this file identity.
                        } else if seen_files.len() >= max_retained_handles {
                            report.issues.push(FileScanIssue {
                                path: normalized.clone(),
                                detail: format!(
                                    "file identity handle budget of {max_retained_handles} reached; scan stopped before all entries were identified"
                                ),
                            });
                            report.truncated = true;
                            break 'roots;
                        } else {
                            seen_files.insert(handle);
                            reclaimable_bytes = logical_bytes;
                        }
                    }
                    Err(error) => {
                        report.issues.push(FileScanIssue {
                            path: normalized.clone(),
                            detail: format!("file identity unavailable: {error}"),
                        });
                    }
                }
            }
            let modified_unix_seconds = modified.ok().and_then(|modified| {
                modified
                    .duration_since(std::time::UNIX_EPOCH)
                    .ok()
                    .map(|duration| duration.as_secs())
            });
            let assessment =
                assess_path_normalized(&normalized, &normalized_exclusions, || ownership.clone());
            report.candidates.push(FileCandidate {
                path: normalized,
                is_directory,
                is_link,
                logical_bytes,
                reclaimable_bytes,
                assessment,
                modified_unix_seconds,
            });
        }
    }

    report
        .candidates
        .sort_by(|left, right| left.path.cmp(&right.path));
    report.issues.sort_by(|left, right| {
        left.path
            .cmp(&right.path)
            .then(left.detail.cmp(&right.detail))
    });
    report
}

pub fn total_reclaimable_bytes(report: &FileScanReport) -> u64 {
    report
        .candidates
        .iter()
        .map(|candidate| candidate.reclaimable_bytes)
        .sum()
}

#[derive(Clone, Debug, Serialize)]
pub struct RegistryScanRoot {
    pub key_path: String,
    pub view: RegistryView,
    pub evidence: Vec<OwnershipEvidence>,
    pub shared_key: bool,
    pub match_terms: Vec<String>,
}

#[derive(Clone, Debug, Serialize)]
pub struct RegistryScanOptions {
    pub roots: Vec<RegistryScanRoot>,
    pub intensity: ScanIntensity,
    pub custom_exclusions: Vec<String>,
    pub max_depth: usize,
    pub max_entries: usize,
    pub cancel_after_entries: Option<usize>,
    #[serde(skip)]
    pub cancel_requested: Option<Arc<AtomicBool>>,
}

#[derive(Clone, Debug, Eq, PartialEq, Serialize)]
pub enum RegistryCandidateKind {
    Key,
    Value,
}

#[derive(Clone, Debug, Serialize)]
pub struct RegistryCandidate {
    pub key_path: String,
    pub value_name: Option<String>,
    pub view: RegistryView,
    pub kind: RegistryCandidateKind,
    pub shared_parent: bool,
    pub assessment: CandidateAssessment,
}

#[derive(Clone, Debug, Eq, PartialEq, Serialize)]
pub struct RegistryScanIssue {
    pub key_path: String,
    pub detail: String,
}

#[derive(Clone, Debug, Eq, PartialEq)]
pub struct RegistryExcludedBranch {
    pub key_path: String,
    pub view: RegistryView,
}

#[derive(Clone, Debug, Default, Serialize)]
pub struct RegistryScanReport {
    pub candidates: Vec<RegistryCandidate>,
    pub issues: Vec<RegistryScanIssue>,
    pub truncated: bool,
    pub cancelled: bool,
    /// Branches deliberately hidden by custom exclusions. They do not produce
    /// candidates or traversal issues, but automatic cleanup must not select an
    /// ancestor key that would remove them.
    #[serde(skip)]
    pub excluded_branches: Vec<RegistryExcludedBranch>,
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum RegistryValueVisit {
    Complete,
    Truncated,
    Cancelled,
}

pub type RegistryKeyContents = (
    Result<Vec<String>, String>,
    Result<Vec<(String, String)>, String>,
);

pub trait RegistryProvider {
    fn subkeys(&self, view: &RegistryView, key_path: &str) -> Result<Vec<String>, String>;
    fn values(&self, view: &RegistryView, key_path: &str) -> Result<Vec<(String, String)>, String>;

    /// Check whether the key's values can be read without retaining or decoding
    /// them for matching. Providers that can distinguish access checks from
    /// value enumeration may override this.
    fn values_readable(&self, view: &RegistryView, key_path: &str) -> Result<(), String> {
        self.values(view, key_path).map(|_| ())
    }

    /// Visit values with bounded count/byte work and cancellation. The default
    /// gives older providers the same safety without changing their contract.
    fn visit_values(
        &self,
        view: &RegistryView,
        key_path: &str,
        max_values: usize,
        max_bytes: usize,
        cancel: Option<&AtomicBool>,
        visit: &mut dyn FnMut(&str, &str),
    ) -> Result<RegistryValueVisit, String> {
        let values = self.values(view, key_path)?;
        let mut bytes = 0usize;
        for (count, (name, data)) in values.into_iter().enumerate() {
            if cancel.is_some_and(|cancel| cancel.load(Ordering::Acquire)) {
                return Ok(RegistryValueVisit::Cancelled);
            }
            let entry_bytes = name.len().saturating_add(data.len());
            if count >= max_values || bytes.saturating_add(entry_bytes) > max_bytes {
                return Ok(RegistryValueVisit::Truncated);
            }
            bytes = bytes.saturating_add(entry_bytes);
            visit(&name, &data);
        }
        if cancel.is_some_and(|cancel| cancel.load(Ordering::Acquire)) {
            return Ok(RegistryValueVisit::Cancelled);
        }
        Ok(RegistryValueVisit::Complete)
    }

    /// Read subkeys and values with one provider round-trip. Providers whose
    /// keys are expensive to open (the real Windows registry) override this
    /// so each scanned key is opened once instead of twice.
    fn key_contents(&self, view: &RegistryView, key_path: &str) -> RegistryKeyContents {
        (self.subkeys(view, key_path), self.values(view, key_path))
    }
}

pub fn scan_registry_roots(
    provider: &dyn RegistryProvider,
    options: &RegistryScanOptions,
) -> RegistryScanReport {
    scan_registry_with_context(provider, options, |_, _, _| {})
}

const MAX_REGISTRY_VALUES_PER_KEY: usize = 4_096;
const MAX_REGISTRY_VALUE_BYTES_PER_KEY: usize = 1 << 20;

enum RegistryContext {
    Parent,
    Incomplete,
}

fn compile_match_terms(terms: &[String]) -> Vec<String> {
    let mut compiled = terms
        .iter()
        .map(|term| term.trim().to_ascii_lowercase())
        .filter(|term| !term.is_empty())
        .collect::<Vec<_>>();
    compiled.sort();
    compiled.dedup();
    compiled
}

fn matches_compiled_terms(name: &str, data: &str, terms: &[String]) -> bool {
    if terms.is_empty() {
        return false;
    }
    let name = name.to_ascii_lowercase();
    let data = data.to_ascii_lowercase();
    terms
        .iter()
        .any(|term| name.contains(term) || data.contains(term))
}

fn registry_view_id(view: &RegistryView) -> u8 {
    match view {
        RegistryView::X64 => 0,
        RegistryView::X86 => 1,
    }
}

fn scan_registry_with_context(
    provider: &dyn RegistryProvider,
    options: &RegistryScanOptions,
    mut record_context: impl FnMut(&RegistryView, &str, RegistryContext),
) -> RegistryScanReport {
    let mut report = RegistryScanReport::default();
    let mut seen = HashSet::new();
    let mut visited = 0usize;
    let mut roots = options.roots.clone();
    roots.sort_by_key(|root| normalize_registry_path(&root.key_path));
    let normalized_exclusions = normalize_exclusions(&options.custom_exclusions);

    'roots: for root in roots {
        let terms = compile_match_terms(&root.match_terms);
        let mut stack = vec![(root.key_path.clone(), 0usize)];
        while let Some((key_path, depth)) = stack.pop() {
            if visited >= options.max_entries {
                report.truncated = true;
                break 'roots;
            }
            if options
                .cancel_after_entries
                .is_some_and(|limit| visited >= limit)
                || options
                    .cancel_requested
                    .as_ref()
                    .is_some_and(|cancel| cancel.load(Ordering::Acquire))
            {
                report.cancelled = true;
                break 'roots;
            }
            visited += 1;
            let normalized = normalize_registry_path(&key_path);
            if normalized_exclusions
                .iter()
                .any(|exclusion| path_is_within_normalized(&normalized, exclusion))
            {
                report.excluded_branches.push(RegistryExcludedBranch {
                    key_path: normalized,
                    view: root.view.clone(),
                });
                continue;
            }

            let mut matched_values = Vec::new();
            let mut value_visit = RegistryValueVisit::Complete;
            let values_result = if root.shared_key {
                match provider.visit_values(
                    &root.view,
                    &key_path,
                    MAX_REGISTRY_VALUES_PER_KEY,
                    MAX_REGISTRY_VALUE_BYTES_PER_KEY,
                    options.cancel_requested.as_deref(),
                    &mut |name, data| {
                        if matches_compiled_terms(name, data, &terms) {
                            matched_values.push((name.to_owned(), data.to_owned()));
                        }
                    },
                ) {
                    Ok(outcome) => {
                        value_visit = outcome;
                        Ok(())
                    }
                    Err(error) => Err(error),
                }
            } else {
                provider.values_readable(&root.view, &key_path)
            };

            if matches!(value_visit, RegistryValueVisit::Cancelled) {
                report.cancelled = true;
                break 'roots;
            }
            let subkeys_result = provider.subkeys(&root.view, &key_path);
            let values_truncated = matches!(value_visit, RegistryValueVisit::Truncated);
            if values_result.is_err() || values_truncated || subkeys_result.is_err() {
                record_context(&root.view, &normalized, RegistryContext::Incomplete);
            }
            let key_accessible = values_result.is_ok() || subkeys_result.is_ok();
            if values_truncated {
                report.truncated = true;
                report.issues.push(RegistryScanIssue {
                    key_path: normalized.clone(),
                    detail: "value count or byte limit reached; values were not fully examined"
                        .into(),
                });
                matched_values.clear();
            } else if let Err(error) = &values_result {
                report.issues.push(RegistryScanIssue {
                    key_path: normalized.clone(),
                    detail: format!("values unavailable: {error}"),
                });
            }
            let subkeys = match subkeys_result {
                Ok(subkeys) => subkeys,
                Err(error) => {
                    report.issues.push(RegistryScanIssue {
                        key_path: normalized.clone(),
                        detail: format!("subkeys unavailable: {error}"),
                    });
                    Vec::new()
                }
            };
            if !key_accessible {
                continue;
            }

            // Record branches even when depth limits or exclusions hide their children.
            if root.shared_key || !subkeys.is_empty() {
                record_context(&root.view, &normalized, RegistryContext::Parent);
            }
            if root.shared_key {
                for (name, _data) in matched_values {
                    let identity = (
                        registry_view_id(&root.view),
                        normalized.clone(),
                        Some(name.to_ascii_lowercase()),
                    );
                    if seen.insert(identity) {
                        let evidence = evidence_with_detail(
                            &root.evidence,
                            "value in shared key matched owned install term".to_string(),
                        );
                        report.candidates.push(RegistryCandidate {
                            key_path: normalized.clone(),
                            value_name: Some(name),
                            view: root.view.clone(),
                            kind: RegistryCandidateKind::Value,
                            shared_parent: true,
                            assessment: assess_candidate_normalized(
                                &normalized,
                                &evidence,
                                &options.intensity,
                                false,
                                false,
                                &normalized_exclusions,
                            ),
                        });
                    }
                }
            } else {
                let identity = (registry_view_id(&root.view), normalized.clone(), None);
                if seen.insert(identity) {
                    report.candidates.push(RegistryCandidate {
                        key_path: normalized.clone(),
                        value_name: None,
                        view: root.view.clone(),
                        kind: RegistryCandidateKind::Key,
                        shared_parent: false,
                        assessment: assess_candidate_normalized(
                            &normalized,
                            &root.evidence,
                            &options.intensity,
                            false,
                            false,
                            &normalized_exclusions,
                        ),
                    });
                }
            }

            if depth < options.max_depth {
                for child in subkeys {
                    stack.push((format!("{}\\{}", key_path, child), depth + 1));
                }
            } else if !subkeys.is_empty() {
                report.issues.push(RegistryScanIssue {
                    key_path: normalized.clone(),
                    detail: "depth limit reached; descendant keys were not scanned".into(),
                });
                record_context(&root.view, &normalized, RegistryContext::Incomplete);
            }
        }
    }

    report.candidates.sort_by(|left, right| {
        left.key_path
            .cmp(&right.key_path)
            .then(left.value_name.cmp(&right.value_name))
    });
    report.issues.sort_by(|left, right| {
        left.key_path
            .cmp(&right.key_path)
            .then(left.detail.cmp(&right.detail))
    });
    report
}

fn evidence_with_detail(evidence: &[OwnershipEvidence], detail: String) -> Vec<OwnershipEvidence> {
    let mut evidence = evidence.to_vec();
    evidence.push(OwnershipEvidence {
        kind: EvidenceKind::TracedChange,
        detail,
        confidence: Confidence::Medium,
    });
    evidence
}

fn normalize_registry_path(path: &str) -> String {
    let mut normalized = String::with_capacity(path.len());
    for character in path.chars() {
        if character == '/' {
            normalized.push('\\');
        } else {
            normalized.push(character.to_ascii_lowercase());
        }
    }
    while normalized.ends_with('\\') {
        normalized.pop();
    }
    normalized
}

fn is_reparse_point(metadata: &std::fs::Metadata) -> bool {
    #[cfg(windows)]
    {
        use std::os::windows::fs::MetadataExt;
        const FILE_ATTRIBUTE_REPARSE_POINT: u32 = 0x400;
        metadata.file_type().is_symlink()
            || metadata.file_attributes() & FILE_ATTRIBUTE_REPARSE_POINT != 0
    }
    #[cfg(not(windows))]
    {
        metadata.file_type().is_symlink()
    }
}

fn path_display(path: &Path) -> String {
    normalize_path(&path.to_string_lossy())
}

#[derive(Clone, Debug, Eq, Hash, PartialEq)]
enum CleanupTargetIdentity {
    File(String),
    RegistryKey(u8, String),
    RegistryValue(u8, String, String),
}

fn path_or_ancestor_in_set(path: &str, set: &HashSet<String>) -> bool {
    let mut current = path;
    loop {
        if set.contains(current) {
            return true;
        }
        let Some(index) = current.rfind('\\') else {
            return false;
        };
        current = &current[..index];
    }
}

/// Why [`automatic_cleanup_targets`] withholds every file of an incomplete
/// scan, in words for the user. `None` when the scan finished.
pub fn file_cleanup_withheld_reason(report: &FileScanReport) -> Option<String> {
    if report.cancelled {
        Some("The file scan was cancelled, so no files were selected.".into())
    } else if report.truncated {
        Some(format!(
            "This app has too many files to check in one scan. The scan stopped after {} items, so no files were selected.",
            report.candidates.len()
        ))
    } else {
        None
    }
}

/// Project scan results into automatic cleanup targets. Only exact eligible
/// leaves are emitted: recursive directory and registry-key targets can absorb
/// protected, excluded, shared, unreadable, or unenumerated descendants, so the
/// projection never expands a candidate into its subtree.
pub fn automatic_cleanup_targets(
    file_report: &FileScanReport,
    registry_report: &RegistryScanReport,
) -> Vec<CleanupTarget> {
    let mut targets = Vec::new();
    let mut emitted = HashSet::new();

    if !file_report.cancelled && !file_report.truncated {
        let issue_paths = file_report
            .issues
            .iter()
            .map(|issue| normalize_path(&issue.path))
            .filter(|path| !path.is_empty())
            .collect::<HashSet<_>>();
        for candidate in &file_report.candidates {
            if candidate.assessment.disposition != CandidateDisposition::Candidate
                || candidate.is_directory
                || candidate.is_link
            {
                continue;
            }
            let normalized = normalize_path(&candidate.path);
            if normalized.is_empty() || path_or_ancestor_in_set(&normalized, &issue_paths) {
                continue;
            }
            if emitted.insert(CleanupTargetIdentity::File(normalized)) {
                targets.push(CleanupTarget::File {
                    path: candidate.path.clone(),
                });
            }
        }
    }

    if !registry_report.cancelled && !registry_report.truncated {
        let mut issue_exact = HashSet::new();
        let mut issue_blocks = HashSet::new();
        for issue in &registry_report.issues {
            let normalized = normalize_registry_path(&issue.key_path);
            if normalized.is_empty() {
                continue;
            }
            // RegistryScanIssue does not carry a view; propagate conservatively
            // rather than allowing a parent in either view to absorb the issue.
            for view in [0u8, 1u8] {
                issue_exact.insert((view, normalized.clone()));
                let mut current = normalized.as_str();
                loop {
                    issue_blocks.insert((view, current.to_owned()));
                    let Some(index) = current.rfind('\\') else {
                        break;
                    };
                    current = &current[..index];
                }
            }
        }

        let mut excluded_blocks = HashSet::new();
        for excluded in &registry_report.excluded_branches {
            let normalized = normalize_registry_path(&excluded.key_path);
            if normalized.is_empty() {
                continue;
            }
            let view = registry_view_id(&excluded.view);
            let mut current = normalized.as_str();
            loop {
                excluded_blocks.insert((view, current.to_owned()));
                let Some(index) = current.rfind('\\') else {
                    break;
                };
                current = &current[..index];
            }
        }

        let mut descendant_keys = HashSet::new();
        let mut value_keys = HashSet::new();
        let mut non_candidate_keys = HashSet::new();
        for candidate in &registry_report.candidates {
            let normalized = normalize_registry_path(&candidate.key_path);
            if normalized.is_empty() {
                continue;
            }
            let view = registry_view_id(&candidate.view);
            if candidate.assessment.disposition != CandidateDisposition::Candidate {
                non_candidate_keys.insert((view, normalized.clone()));
            }
            if candidate.kind == RegistryCandidateKind::Value {
                value_keys.insert((view, normalized.clone()));
            }
            let mut current = normalized.as_str();
            while let Some(index) = current.rfind('\\') {
                current = &current[..index];
                descendant_keys.insert((view, current.to_owned()));
            }
        }

        for candidate in &registry_report.candidates {
            if candidate.assessment.disposition != CandidateDisposition::Candidate {
                continue;
            }
            let normalized = normalize_registry_path(&candidate.key_path);
            if normalized.is_empty() {
                continue;
            }
            let view = registry_view_id(&candidate.view);
            match candidate.kind {
                RegistryCandidateKind::Key => {
                    let identity = (view, normalized.clone());
                    if candidate.shared_parent
                        || descendant_keys.contains(&identity)
                        || value_keys.contains(&identity)
                        || non_candidate_keys.contains(&identity)
                        || issue_blocks.contains(&identity)
                        || excluded_blocks.contains(&identity)
                    {
                        continue;
                    }
                    if emitted.insert(CleanupTargetIdentity::RegistryKey(view, normalized)) {
                        targets.push(CleanupTarget::RegistryKey {
                            path: candidate.key_path.clone(),
                            view: candidate.view.clone(),
                        });
                    }
                }
                RegistryCandidateKind::Value => {
                    let Some(value_name) = &candidate.value_name else {
                        continue;
                    };
                    if issue_exact.contains(&(view, normalized.clone())) {
                        continue;
                    }
                    if emitted.insert(CleanupTargetIdentity::RegistryValue(
                        view,
                        normalized,
                        value_name.to_ascii_lowercase(),
                    )) {
                        targets.push(CleanupTarget::RegistryValue {
                            key_path: candidate.key_path.clone(),
                            value_name: value_name.clone(),
                            view: candidate.view.clone(),
                        });
                    }
                }
            }
        }
    }

    targets
}

#[derive(Clone, Debug, Eq, PartialEq, Serialize, serde::Deserialize)]
pub struct SnapshotEntryMetadata {
    pub is_dir: bool,
    pub len_bytes: u64,
    pub modified_unix_seconds: Option<i64>,
    pub readonly: bool,
}

#[derive(Clone, Debug, Default, Eq, PartialEq, Serialize, serde::Deserialize)]
pub struct FileSystemSnapshot {
    pub root: String,
    pub entries: std::collections::BTreeMap<String, SnapshotEntryMetadata>,
    pub truncated: bool,
    pub issues: Vec<String>,
}

#[derive(Clone, Debug, Default, Eq, PartialEq, Serialize, serde::Deserialize)]
pub struct FileSystemSnapshotDiff {
    pub added: Vec<String>,
    pub removed: Vec<String>,
    pub modified: Vec<String>,
}

pub fn snapshot_file_tree(root: &Path, max_entries: usize) -> FileSystemSnapshot {
    let mut snapshot = FileSystemSnapshot {
        root: root.display().to_string(),
        ..FileSystemSnapshot::default()
    };
    for result in WalkDir::new(root).follow_links(false) {
        if snapshot.entries.len() >= max_entries {
            snapshot.truncated = true;
            break;
        }
        let entry = match result {
            Ok(entry) => entry,
            Err(error) => {
                snapshot.issues.push(error.to_string());
                continue;
            }
        };
        let metadata = match entry.metadata() {
            Ok(metadata) => metadata,
            Err(error) => {
                snapshot
                    .issues
                    .push(format!("{}: {error}", entry.path().display()));
                continue;
            }
        };
        let relative = entry
            .path()
            .strip_prefix(root)
            .unwrap_or(entry.path())
            .display()
            .to_string()
            .replace('/', "\\")
            .to_ascii_lowercase();
        if relative.is_empty() {
            continue;
        }
        snapshot.entries.insert(
            relative,
            SnapshotEntryMetadata {
                is_dir: metadata.is_dir(),
                len_bytes: if metadata.is_file() {
                    metadata.len()
                } else {
                    0
                },
                modified_unix_seconds: metadata
                    .modified()
                    .ok()
                    .and_then(|time| time.duration_since(std::time::UNIX_EPOCH).ok())
                    .map(|duration| duration.as_secs() as i64),
                readonly: metadata.permissions().readonly(),
            },
        );
    }
    snapshot
}

pub fn diff_file_snapshots(
    before: &FileSystemSnapshot,
    after: &FileSystemSnapshot,
) -> FileSystemSnapshotDiff {
    let mut diff = FileSystemSnapshotDiff::default();
    for (path, metadata) in &after.entries {
        match before.entries.get(path) {
            None => diff.added.push(path.clone()),
            Some(previous) if previous != metadata => diff.modified.push(path.clone()),
            Some(_) => {}
        }
    }
    for path in before.entries.keys() {
        if !after.entries.contains_key(path) {
            diff.removed.push(path.clone());
        }
    }
    diff
}

#[cfg(test)]
mod tests {
    use super::*;
    use wcleaner_core::CandidateDisposition;

    #[test]
    fn snapshot_diff_reports_added_removed_and_modified_paths() {
        let temp = tempfile::tempdir().unwrap();
        let root = temp.path();
        std::fs::write(root.join("same.txt"), "same").unwrap();
        std::fs::write(root.join("changed.txt"), "before").unwrap();
        std::fs::write(root.join("removed.txt"), "removed").unwrap();
        let before = snapshot_file_tree(root, 100);
        std::fs::remove_file(root.join("removed.txt")).unwrap();
        std::fs::write(root.join("changed.txt"), "afterwards").unwrap();
        std::fs::create_dir(root.join("new-dir")).unwrap();
        std::fs::write(root.join("new-dir").join("new.txt"), "new").unwrap();
        let after = snapshot_file_tree(root, 100);
        let diff = diff_file_snapshots(&before, &after);
        assert!(diff.added.iter().any(|path| path.ends_with("new.txt")));
        assert!(
            diff.removed
                .iter()
                .any(|path| path.ends_with("removed.txt"))
        );
        assert!(
            diff.modified
                .iter()
                .any(|path| path.ends_with("changed.txt"))
        );
        assert!(!diff.modified.iter().any(|path| path.ends_with("same.txt")));
    }

    #[test]
    fn automatic_cleanup_targets_uses_exact_leaves_and_never_absorbs_protected_children() {
        let assessment = |disposition| CandidateAssessment {
            disposition,
            reasons: vec![],
        };
        let files = FileScanReport {
            candidates: vec![
                FileCandidate {
                    path: r"c:\fixture".into(),
                    is_directory: true,
                    is_link: false,
                    logical_bytes: 0,
                    reclaimable_bytes: 0,
                    assessment: assessment(CandidateDisposition::Candidate),
                    modified_unix_seconds: None,
                },
                FileCandidate {
                    path: r"c:\fixture\child.exe".into(),
                    is_directory: false,
                    is_link: false,
                    logical_bytes: 1,
                    reclaimable_bytes: 1,
                    assessment: assessment(CandidateDisposition::Candidate),
                    modified_unix_seconds: None,
                },
                FileCandidate {
                    path: r"c:\fixture\shared.dll".into(),
                    is_directory: false,
                    is_link: false,
                    logical_bytes: 1,
                    reclaimable_bytes: 1,
                    assessment: assessment(CandidateDisposition::ManualReview),
                    modified_unix_seconds: None,
                },
            ],
            issues: vec![],
            truncated: false,
            cancelled: false,
        };
        let registry = RegistryScanReport {
            candidates: vec![
                RegistryCandidate {
                    key_path: r"HKCU\Software\Fixture".into(),
                    value_name: None,
                    view: RegistryView::X64,
                    kind: RegistryCandidateKind::Key,
                    shared_parent: false,
                    assessment: assessment(CandidateDisposition::Candidate),
                },
                RegistryCandidate {
                    key_path: r"HKCU\Software\Fixture".into(),
                    value_name: Some("Value".into()),
                    view: RegistryView::X64,
                    kind: RegistryCandidateKind::Value,
                    shared_parent: true,
                    assessment: assessment(CandidateDisposition::Candidate),
                },
                RegistryCandidate {
                    key_path: r"HKCU\Software\Fixture\Child".into(),
                    value_name: None,
                    view: RegistryView::X64,
                    kind: RegistryCandidateKind::Key,
                    shared_parent: false,
                    assessment: assessment(CandidateDisposition::Candidate),
                },
            ],
            issues: vec![],
            truncated: false,
            cancelled: false,
            excluded_branches: vec![],
        };
        let targets = automatic_cleanup_targets(&files, &registry);
        assert_eq!(targets.len(), 3, "{targets:?}");
        assert!(matches!(
            &targets[0],
            CleanupTarget::File { path } if path == r"c:\fixture\child.exe"
        ));
        assert!(matches!(
            &targets[1],
            CleanupTarget::RegistryValue { key_path, value_name, view }
                if key_path == r"HKCU\Software\Fixture"
                    && value_name == "Value"
                    && *view == RegistryView::X64
        ));
        assert!(matches!(
            &targets[2],
            CleanupTarget::RegistryKey { path, view }
                if path == r"HKCU\Software\Fixture\Child"
                    && *view == RegistryView::X64
        ));
        assert!(
            !targets
                .iter()
                .any(|target| matches!(target, CleanupTarget::Directory { .. }))
        );
        assert!(!targets.iter().any(|target| matches!(
            target,
            CleanupTarget::File { path } if path.ends_with("shared.dll")
        )));
    }

    #[test]
    fn automatic_cleanup_targets_preserve_registry_view_and_component_boundaries() {
        let candidate = |path: &str, view: RegistryView| RegistryCandidate {
            key_path: path.into(),
            value_name: None,
            view,
            kind: RegistryCandidateKind::Key,
            shared_parent: false,
            assessment: CandidateAssessment {
                disposition: CandidateDisposition::Candidate,
                reasons: vec![],
            },
        };
        let registry = RegistryScanReport {
            candidates: vec![
                candidate(r"HKLM\Software\Fixture", RegistryView::X64),
                candidate(r"HKLM\Software\Fixture", RegistryView::X86),
                candidate(r"HKLM\Software\Fixture\Child", RegistryView::X86),
                candidate(r"HKLM\Software\Fixture2", RegistryView::X64),
                RegistryCandidate {
                    key_path: r"HKLM\Software\Fixture".into(),
                    value_name: Some("OwnedValue".into()),
                    view: RegistryView::X86,
                    kind: RegistryCandidateKind::Value,
                    shared_parent: true,
                    assessment: CandidateAssessment {
                        disposition: CandidateDisposition::Candidate,
                        reasons: vec![],
                    },
                },
            ],
            issues: vec![],
            truncated: false,
            cancelled: false,
            excluded_branches: vec![],
        };
        let targets = automatic_cleanup_targets(&FileScanReport::default(), &registry);
        assert_eq!(targets.len(), 4, "{targets:?}");
        assert!(matches!(
            &targets[0],
            CleanupTarget::RegistryKey { path, view }
                if path == r"HKLM\Software\Fixture" && *view == RegistryView::X64
        ));
        assert!(matches!(
            &targets[1],
            CleanupTarget::RegistryKey { path, view }
                if path == r"HKLM\Software\Fixture\Child" && *view == RegistryView::X86
        ));
        assert!(matches!(
            &targets[2],
            CleanupTarget::RegistryKey { path, view }
                if path == r"HKLM\Software\Fixture2" && *view == RegistryView::X64
        ));
        assert!(matches!(
            &targets[3],
            CleanupTarget::RegistryValue { key_path, value_name, view }
                if key_path == r"HKLM\Software\Fixture"
                    && value_name == "OwnedValue"
                    && *view == RegistryView::X86
        ));
    }

    #[test]
    fn automatic_cleanup_targets_conservatively_respect_truncation_cancellation_and_issues() {
        let file_candidate = |path: &str| FileCandidate {
            path: path.into(),
            is_directory: false,
            is_link: false,
            logical_bytes: 1,
            reclaimable_bytes: 1,
            assessment: CandidateAssessment {
                disposition: CandidateDisposition::Candidate,
                reasons: vec![],
            },
            modified_unix_seconds: None,
        };
        let key_candidate = |path: &str| RegistryCandidate {
            key_path: path.into(),
            value_name: None,
            view: RegistryView::X64,
            kind: RegistryCandidateKind::Key,
            shared_parent: false,
            assessment: CandidateAssessment {
                disposition: CandidateDisposition::Candidate,
                reasons: vec![],
            },
        };
        let files = FileScanReport {
            candidates: vec![
                file_candidate(r"c:\fixture\ok.exe"),
                file_candidate(r"c:\fixture\locked.exe"),
            ],
            issues: vec![FileScanIssue {
                path: r"C:\Fixture\locked.exe".into(),
                detail: "metadata unavailable".into(),
            }],
            truncated: false,
            cancelled: false,
        };
        let registry = RegistryScanReport {
            candidates: vec![key_candidate(r"HKLM\Software\Fixture")],
            issues: vec![RegistryScanIssue {
                key_path: r"HKLM\Software\Fixture\Unreadable".into(),
                detail: "subkeys unavailable".into(),
            }],
            truncated: false,
            cancelled: false,
            excluded_branches: vec![],
        };
        let targets = automatic_cleanup_targets(&files, &registry);
        assert_eq!(targets.len(), 1, "{targets:?}");
        assert!(matches!(
            &targets[0],
            CleanupTarget::File { path } if path == r"c:\fixture\ok.exe"
        ));

        let mut truncated_files = files.clone();
        truncated_files.truncated = true;
        assert!(automatic_cleanup_targets(&truncated_files, &registry).is_empty());
        let mut cancelled_files = files.clone();
        cancelled_files.cancelled = true;
        assert!(automatic_cleanup_targets(&cancelled_files, &registry).is_empty());
        let mut truncated_registry = registry.clone();
        truncated_registry.truncated = true;
        assert!(
            automatic_cleanup_targets(&FileScanReport::default(), &truncated_registry).is_empty()
        );
        let mut cancelled_registry = registry.clone();
        cancelled_registry.cancelled = true;
        assert!(
            automatic_cleanup_targets(&FileScanReport::default(), &cancelled_registry).is_empty()
        );
    }

    #[test]
    fn automatic_cleanup_targets_reject_recursive_registry_parent_with_manual_review_descendant() {
        let registry = RegistryScanReport {
            candidates: vec![
                RegistryCandidate {
                    key_path: r"HKLM\Software\Fixture".into(),
                    value_name: None,
                    view: RegistryView::X64,
                    kind: RegistryCandidateKind::Key,
                    shared_parent: false,
                    assessment: CandidateAssessment {
                        disposition: CandidateDisposition::Candidate,
                        reasons: vec![],
                    },
                },
                RegistryCandidate {
                    key_path: r"HKLM\Software\Fixture\Shared".into(),
                    value_name: None,
                    view: RegistryView::X64,
                    kind: RegistryCandidateKind::Key,
                    shared_parent: false,
                    assessment: CandidateAssessment {
                        disposition: CandidateDisposition::ManualReview,
                        reasons: vec![],
                    },
                },
            ],
            issues: vec![],
            truncated: false,
            cancelled: false,
            excluded_branches: vec![],
        };
        assert!(automatic_cleanup_targets(&FileScanReport::default(), &registry).is_empty());
    }

    #[test]
    fn scan_deduplicates_overlapping_paths_and_hard_links() {
        let temp = tempfile::tempdir().unwrap();
        let install = temp.path().join("Fixture");
        std::fs::create_dir_all(&install).unwrap();
        std::fs::write(install.join("app.exe"), b"fixture").unwrap();
        std::fs::hard_link(install.join("app.exe"), install.join("copy.exe")).unwrap();
        let roots = vec![
            FileScanRoot::owned_install_path(&install, "install key"),
            FileScanRoot::owned_install_path(&install, "install key"),
        ];
        let report = scan_file_roots(&FileScanOptions {
            roots,
            intensity: ScanIntensity::Safe,
            custom_exclusions: vec![],
            max_depth: 8,
            max_entries: 100,
            cancel_after_entries: None,
            cancel_requested: None,
        });
        let files = report
            .candidates
            .iter()
            .filter(|candidate| !candidate.is_directory)
            .collect::<Vec<_>>();
        assert_eq!(files.len(), 2);
        assert_eq!(
            files
                .iter()
                .map(|candidate| candidate.logical_bytes)
                .sum::<u64>(),
            14
        );
        let mut reclaimable_by_name = files
            .iter()
            .map(|candidate| candidate.reclaimable_bytes)
            .collect::<Vec<_>>();
        reclaimable_by_name.sort_unstable();
        assert_eq!(reclaimable_by_name, vec![0, 7]);
        assert_eq!(total_reclaimable_bytes(&report), 7);
        assert!(report.issues.is_empty(), "{:?}", report.issues);
    }

    #[cfg(unix)]
    #[test]
    fn unix_symlinked_scan_root_is_rejected_without_traversing_target() {
        let temp = tempfile::tempdir().unwrap();
        let outside = temp.path().join("Outside");
        std::fs::create_dir_all(&outside).unwrap();
        std::fs::write(outside.join("must-survive.txt"), b"outside").unwrap();
        let root_link = temp.path().join("RedirectedProfile");
        std::os::unix::fs::symlink(&outside, &root_link).unwrap();

        let report = scan_file_roots(&FileScanOptions {
            roots: vec![FileScanRoot::owned_install_path(&root_link, "install key")],
            intensity: ScanIntensity::Safe,
            custom_exclusions: vec![],
            max_depth: 8,
            max_entries: 100,
            cancel_after_entries: None,
            cancel_requested: None,
        });

        assert!(report.candidates.is_empty(), "{:?}", report.candidates);
        assert!(
            report.issues.iter().any(|issue| {
                issue.path == normalize_path(&root_link.to_string_lossy())
                    && issue.detail.contains("link or reparse point")
            }),
            "{:?}",
            report.issues
        );
        assert!(!report.truncated);
        assert!(!report.cancelled);
        assert_eq!(
            std::fs::read(outside.join("must-survive.txt")).unwrap(),
            b"outside"
        );
    }

    #[cfg(unix)]
    #[test]
    fn unix_symlinked_directories_are_not_traversed_inside_scope() {
        let temp = tempfile::tempdir().unwrap();
        let install = temp.path().join("Fixture");
        let outside = temp.path().join("Outside");
        std::fs::create_dir_all(&install).unwrap();
        std::fs::create_dir_all(&outside).unwrap();
        std::fs::write(install.join("app.exe"), b"fixture").unwrap();
        std::fs::write(outside.join("must-survive.txt"), b"outside").unwrap();
        let child_link = install.join("redirected");
        std::os::unix::fs::symlink(&outside, &child_link).unwrap();

        let report = scan_file_roots(&FileScanOptions {
            roots: vec![FileScanRoot::owned_install_path(&install, "install key")],
            intensity: ScanIntensity::Safe,
            custom_exclusions: vec![],
            max_depth: 8,
            max_entries: 100,
            cancel_after_entries: None,
            cancel_requested: None,
        });

        let link = report
            .candidates
            .iter()
            .find(|candidate| candidate.path == normalize_path(&child_link.to_string_lossy()))
            .expect("symlink itself should be indexed");
        assert!(link.is_link);
        assert!(!link.is_directory);
        assert_eq!(link.logical_bytes, 0);
        assert_eq!(link.reclaimable_bytes, 0);
        assert!(
            !report
                .candidates
                .iter()
                .any(|candidate| candidate.path.ends_with("must-survive.txt")),
            "{:?}",
            report.candidates
        );
        assert!(report.issues.is_empty(), "{:?}", report.issues);
        assert!(!report.truncated);
        assert!(!report.cancelled);
    }

    #[cfg(unix)]
    #[test]
    fn unix_permission_denied_paths_are_reported_and_scan_continues() {
        use std::os::unix::fs::PermissionsExt;

        struct PermissionReset {
            path: PathBuf,
            permissions: std::fs::Permissions,
        }

        impl Drop for PermissionReset {
            fn drop(&mut self) {
                let _ = std::fs::set_permissions(&self.path, self.permissions.clone());
            }
        }

        let temp = tempfile::tempdir().unwrap();
        let install = temp.path().join("Fixture");
        let denied_dir = install.join("denied-dir");
        std::fs::create_dir_all(&denied_dir).unwrap();
        std::fs::write(install.join("before.txt"), b"before").unwrap();
        std::fs::write(install.join("after.txt"), b"after").unwrap();
        std::fs::write(denied_dir.join("hidden.txt"), b"hidden").unwrap();
        let unreadable = install.join("unreadable.exe");
        std::fs::write(&unreadable, b"locked").unwrap();

        let dir_reset = PermissionReset {
            path: denied_dir.clone(),
            permissions: std::fs::metadata(&denied_dir).unwrap().permissions(),
        };
        let file_reset = PermissionReset {
            path: unreadable.clone(),
            permissions: std::fs::metadata(&unreadable).unwrap().permissions(),
        };
        std::fs::set_permissions(&denied_dir, std::fs::Permissions::from_mode(0o000)).unwrap();
        std::fs::set_permissions(&unreadable, std::fs::Permissions::from_mode(0o000)).unwrap();
        let dir_denied = std::fs::read_dir(&denied_dir).is_err();
        let file_denied = std::fs::File::open(&unreadable).is_err();
        if !dir_denied && !file_denied {
            drop(dir_reset);
            drop(file_reset);
            return;
        }

        let report = scan_file_roots(&FileScanOptions {
            roots: vec![FileScanRoot::owned_install_path(&install, "install key")],
            intensity: ScanIntensity::Safe,
            custom_exclusions: vec![],
            max_depth: 8,
            max_entries: 100,
            cancel_after_entries: None,
            cancel_requested: None,
        });
        drop(dir_reset);
        drop(file_reset);

        assert!(!report.truncated);
        assert!(!report.cancelled);
        assert!(!report.issues.is_empty());
        for (name, bytes) in [("before.txt", 6), ("after.txt", 5)] {
            let candidate = report
                .candidates
                .iter()
                .find(|candidate| candidate.path.ends_with(name))
                .unwrap_or_else(|| panic!("{name} missing from scan"));
            assert_eq!(candidate.logical_bytes, bytes);
            assert_eq!(candidate.reclaimable_bytes, bytes);
        }
        if file_denied {
            let unreadable_candidate = report
                .candidates
                .iter()
                .find(|candidate| candidate.path.ends_with("unreadable.exe"))
                .expect("denied file metadata should still be indexed");
            assert_eq!(unreadable_candidate.logical_bytes, 6);
            assert_eq!(unreadable_candidate.reclaimable_bytes, 0);
            assert!(
                report.issues.iter().any(|issue| {
                    issue.path == normalize_path(&unreadable.to_string_lossy())
                        && issue.detail.contains("file identity unavailable")
                }),
                "{:?}",
                report.issues
            );
        }
        if dir_denied {
            assert!(
                !report
                    .candidates
                    .iter()
                    .any(|candidate| candidate.path.ends_with("hidden.txt")),
                "{:?}",
                report.candidates
            );
            assert!(
                report.issues.iter().any(|issue| {
                    issue.path == normalize_path(&denied_dir.to_string_lossy())
                        && issue.detail.contains("traversal failed")
                }),
                "{:?}",
                report.issues
            );
        }
    }

    #[test]
    fn exclusions_are_reported_without_becoming_candidates() {
        let temp = tempfile::tempdir().unwrap();
        let install = temp.path().join("Fixture");
        std::fs::create_dir_all(&install).unwrap();
        std::fs::write(install.join("app.exe"), b"fixture").unwrap();
        let report = scan_file_roots(&FileScanOptions {
            roots: vec![FileScanRoot::owned_install_path(&install, "install key")],
            intensity: ScanIntensity::Advanced,
            custom_exclusions: vec![install.to_string_lossy().to_string()],
            max_depth: 8,
            max_entries: 100,
            cancel_after_entries: None,
            cancel_requested: None,
        });
        assert!(report.candidates.iter().all(|candidate| {
            candidate.assessment.disposition == CandidateDisposition::Excluded
        }));
    }

    #[test]
    fn traversal_bound_sets_truncated_instead_of_scanning_outside_scope() {
        let temp = tempfile::tempdir().unwrap();
        let install = temp.path().join("Fixture");
        std::fs::create_dir_all(&install).unwrap();
        for index in 0..5 {
            std::fs::write(install.join(format!("file-{index}")), b"fixture").unwrap();
        }
        let report = scan_file_roots(&FileScanOptions {
            roots: vec![FileScanRoot::owned_install_path(&install, "install key")],
            intensity: ScanIntensity::Safe,
            custom_exclusions: vec![],
            max_depth: 8,
            max_entries: 2,
            cancel_after_entries: None,
            cancel_requested: None,
        });
        assert!(report.truncated);
        assert!(report.candidates.len() <= 2);
    }

    #[test]
    fn file_scan_cancellation_is_explicit() {
        let temp = tempfile::tempdir().unwrap();
        let install = temp.path().join("Fixture");
        std::fs::create_dir_all(&install).unwrap();
        for index in 0..5 {
            std::fs::write(install.join(format!("file-{index}")), b"fixture").unwrap();
        }
        let mut options = FileScanOptions {
            roots: vec![FileScanRoot::owned_install_path(&install, "install key")],
            intensity: ScanIntensity::Safe,
            custom_exclusions: vec![],
            max_depth: 8,
            max_entries: 100,
            cancel_after_entries: Some(1),
            cancel_requested: None,
        };
        let bounded = scan_file_roots(&options);
        assert!(bounded.cancelled);
        assert!(!bounded.truncated);
        assert!(bounded.candidates.len() <= 1);

        let cancel = Arc::new(AtomicBool::new(true));
        options.cancel_after_entries = None;
        options.cancel_requested = Some(cancel);
        let requested = scan_file_roots(&options);
        assert!(requested.cancelled);
        assert!(requested.candidates.is_empty());
    }

    #[cfg(windows)]
    #[test]
    fn junctions_are_not_traversed_inside_or_as_scan_roots() {
        let temp = tempfile::tempdir().unwrap();
        let install = temp.path().join("Fixture");
        let outside = temp.path().join("Outside");
        std::fs::create_dir_all(&install).unwrap();
        std::fs::create_dir_all(&outside).unwrap();
        std::fs::write(install.join("app.exe"), b"fixture").unwrap();
        std::fs::write(outside.join("must-survive.txt"), b"outside").unwrap();
        let child_link = install.join("redirected");
        let child_status = std::process::Command::new("cmd")
            .args([
                "/c",
                "mklink",
                "/J",
                &child_link.to_string_lossy(),
                &outside.to_string_lossy(),
            ])
            .status()
            .unwrap();
        assert!(child_status.success());
        let report = scan_file_roots(&FileScanOptions {
            roots: vec![FileScanRoot::owned_install_path(&install, "install key")],
            intensity: ScanIntensity::Safe,
            custom_exclusions: vec![],
            max_depth: 8,
            max_entries: 100,
            cancel_after_entries: None,
            cancel_requested: None,
        });
        assert!(
            !report
                .candidates
                .iter()
                .any(|candidate| candidate.path.ends_with("must-survive.txt")),
            "{:?}",
            report.candidates
        );
        assert!(
            report
                .candidates
                .iter()
                .any(|candidate| candidate.path.ends_with("redirected") && candidate.is_link)
        );

        let root_link = temp.path().join("RootLink");
        let root_status = std::process::Command::new("cmd")
            .args([
                "/c",
                "mklink",
                "/J",
                &root_link.to_string_lossy(),
                &outside.to_string_lossy(),
            ])
            .status()
            .unwrap();
        assert!(root_status.success());
        let report = scan_file_roots(&FileScanOptions {
            roots: vec![FileScanRoot::owned_install_path(&root_link, "install key")],
            intensity: ScanIntensity::Safe,
            custom_exclusions: vec![],
            max_depth: 8,
            max_entries: 100,
            cancel_after_entries: None,
            cancel_requested: None,
        });
        assert!(report.candidates.is_empty());
        assert!(
            report
                .issues
                .iter()
                .any(|issue| issue.detail.contains("reparse point")),
            "{:?}",
            report.issues
        );
    }

    #[cfg(windows)]
    #[test]
    fn locked_file_is_reported_without_counting_reclaimable_bytes() {
        use windows_sys::Win32::Foundation::{CloseHandle, INVALID_HANDLE_VALUE};
        use windows_sys::Win32::Storage::FileSystem::{
            CreateFileW, FILE_ATTRIBUTE_NORMAL, FILE_GENERIC_READ, FILE_GENERIC_WRITE,
            OPEN_EXISTING,
        };

        let temp = tempfile::tempdir().unwrap();
        let install = temp.path().join("Fixture");
        std::fs::create_dir_all(&install).unwrap();
        let locked = install.join("locked.exe");
        std::fs::write(&locked, b"locked").unwrap();
        std::fs::write(install.join("after.exe"), b"after").unwrap();
        let wide = locked
            .to_string_lossy()
            .encode_utf16()
            .chain(std::iter::once(0))
            .collect::<Vec<_>>();
        // SAFETY: `wide` is a null-terminated UTF-16 buffer that outlives the
        // call. Optional pointer parameters are null and no template handle is
        // used. The returned handle is checked before CloseHandle.
        let handle = unsafe {
            CreateFileW(
                wide.as_ptr(),
                FILE_GENERIC_READ | FILE_GENERIC_WRITE,
                0,
                std::ptr::null(),
                OPEN_EXISTING,
                FILE_ATTRIBUTE_NORMAL,
                std::ptr::null_mut(),
            )
        };
        assert_ne!(handle, INVALID_HANDLE_VALUE);
        let report = scan_file_roots(&FileScanOptions {
            roots: vec![FileScanRoot::owned_install_path(&install, "install key")],
            intensity: ScanIntensity::Safe,
            custom_exclusions: vec![],
            max_depth: 8,
            max_entries: 100,
            cancel_after_entries: None,
            cancel_requested: None,
        });
        // SAFETY: `handle` was successfully returned by CreateFileW and is
        // closed exactly once after scanning.
        unsafe {
            CloseHandle(handle);
        }
        assert!(report.candidates.iter().any(|candidate| {
            candidate.path.ends_with("locked.exe") && candidate.reclaimable_bytes == 0
        }));
        assert!(report.candidates.iter().any(|candidate| {
            candidate.path.ends_with("after.exe") && candidate.reclaimable_bytes == 5
        }));
        assert!(
            report
                .issues
                .iter()
                .any(|issue| issue.detail.contains("file identity unavailable")),
            "{:?}",
            report.issues
        );
        assert!(!report.truncated);
        assert!(!report.cancelled);
    }

    #[test]
    fn scan_is_deterministic_for_same_input() {
        let temp = tempfile::tempdir().unwrap();
        let install = temp.path().join("Fixture");
        std::fs::create_dir_all(&install).unwrap();
        std::fs::write(install.join("z.exe"), b"z").unwrap();
        std::fs::write(install.join("a.exe"), b"a").unwrap();
        let options = FileScanOptions {
            roots: vec![FileScanRoot::owned_install_path(&install, "install key")],
            intensity: ScanIntensity::Safe,
            custom_exclusions: vec![],
            max_depth: 8,
            max_entries: 100,
            cancel_after_entries: None,
            cancel_requested: None,
        };
        let first = scan_file_roots(&options);
        let second = scan_file_roots(&options);
        let first_paths = first
            .candidates
            .iter()
            .map(|candidate| candidate.path.clone())
            .collect::<Vec<_>>();
        let second_paths = second
            .candidates
            .iter()
            .map(|candidate| candidate.path.clone())
            .collect::<Vec<_>>();
        assert_eq!(first_paths, second_paths);
    }

    type MemoryRegistryMap =
        std::collections::BTreeMap<String, (Vec<String>, Vec<(String, String)>)>;

    struct MemoryRegistry {
        keys: MemoryRegistryMap,
    }

    impl RegistryProvider for MemoryRegistry {
        fn subkeys(&self, _view: &RegistryView, key_path: &str) -> Result<Vec<String>, String> {
            self.keys
                .get(&normalize_registry_path(key_path))
                .map(|entry| entry.0.clone())
                .ok_or_else(|| "key missing".into())
        }

        fn values(
            &self,
            _view: &RegistryView,
            key_path: &str,
        ) -> Result<Vec<(String, String)>, String> {
            self.keys
                .get(&normalize_registry_path(key_path))
                .map(|entry| entry.1.clone())
                .ok_or_else(|| "key missing".into())
        }
    }

    fn registry_options(root: RegistryScanRoot) -> RegistryScanOptions {
        RegistryScanOptions {
            roots: vec![root],
            intensity: ScanIntensity::Safe,
            custom_exclusions: vec![],
            max_depth: 4,
            max_entries: 100,
            cancel_after_entries: None,
            cancel_requested: None,
        }
    }

    fn strong_evidence() -> Vec<OwnershipEvidence> {
        vec![OwnershipEvidence {
            kind: EvidenceKind::ProductId,
            detail: "fixture product".into(),
            confidence: Confidence::High,
        }]
    }

    #[test]
    fn registry_scan_cancellation_token_is_explicit() {
        let mut keys = std::collections::BTreeMap::new();
        keys.insert(
            normalize_registry_path(r"HKLM\Software\Fixture"),
            (vec![], vec![]),
        );
        let provider = MemoryRegistry { keys };
        let mut options = registry_options(RegistryScanRoot {
            key_path: r"HKLM\Software\Fixture".into(),
            view: RegistryView::X64,
            evidence: strong_evidence(),
            shared_key: false,
            match_terms: vec![],
        });
        options.cancel_requested = Some(Arc::new(AtomicBool::new(true)));
        let report = scan_registry_roots(&provider, &options);
        assert!(report.cancelled);
        assert!(report.candidates.is_empty());
    }

    #[test]
    fn shared_registry_key_proposes_only_matching_owned_value() {
        let mut keys = std::collections::BTreeMap::new();
        keys.insert(
            normalize_registry_path(r"HKLM\Software\Shared"),
            (
                vec!["OtherChild".into()],
                vec![
                    (
                        "FixtureInstallDir".into(),
                        r"C:\Program Files\Fixture".into(),
                    ),
                    ("Unrelated".into(), r"C:\Other".into()),
                ],
            ),
        );
        keys.insert(
            normalize_registry_path(r"HKLM\Software\Shared\OtherChild"),
            (vec![], vec![]),
        );
        let provider = MemoryRegistry { keys };
        let report = scan_registry_roots(
            &provider,
            &registry_options(RegistryScanRoot {
                key_path: r"HKLM\Software\Shared".into(),
                view: RegistryView::X64,
                evidence: strong_evidence(),
                shared_key: true,
                match_terms: vec!["fixture".into()],
            }),
        );
        assert_eq!(report.candidates.len(), 1);
        let candidate = &report.candidates[0];
        assert_eq!(candidate.kind, RegistryCandidateKind::Value);
        assert_eq!(candidate.value_name.as_deref(), Some("FixtureInstallDir"));
        assert!(candidate.shared_parent);
    }

    #[test]
    fn registry_scan_preserves_same_key_from_both_views() {
        let mut keys = std::collections::BTreeMap::new();
        keys.insert(
            normalize_registry_path(r"HKLM\Software\Fixture"),
            (vec![], vec![]),
        );
        let provider = MemoryRegistry { keys };
        let mut options = registry_options(RegistryScanRoot {
            key_path: r"HKLM\Software\Fixture".into(),
            view: RegistryView::X64,
            evidence: strong_evidence(),
            shared_key: false,
            match_terms: vec![],
        });
        options.roots.push(RegistryScanRoot {
            key_path: r"HKLM\Software\Fixture".into(),
            view: RegistryView::X86,
            evidence: strong_evidence(),
            shared_key: false,
            match_terms: vec![],
        });
        let report = scan_registry_roots(&provider, &options);
        assert_eq!(report.candidates.len(), 2);
        assert!(
            report
                .candidates
                .iter()
                .any(|candidate| candidate.view == RegistryView::X64)
        );
        assert!(
            report
                .candidates
                .iter()
                .any(|candidate| candidate.view == RegistryView::X86)
        );
    }

    #[test]
    fn unreadable_registry_key_is_reported_without_guessing() {
        let provider = MemoryRegistry {
            keys: std::collections::BTreeMap::new(),
        };
        let report = scan_registry_roots(
            &provider,
            &registry_options(RegistryScanRoot {
                key_path: r"HKLM\Software\Missing".into(),
                view: RegistryView::X64,
                evidence: strong_evidence(),
                shared_key: false,
                match_terms: vec![],
            }),
        );
        assert!(report.candidates.is_empty());
        assert!(!report.issues.is_empty());
    }

    #[test]
    fn excluded_registry_branch_is_not_traversed() {
        let mut keys = std::collections::BTreeMap::new();
        keys.insert(
            normalize_registry_path(r"HKLM\Software\Fixture"),
            (vec!["Child".into()], vec![]),
        );
        keys.insert(
            normalize_registry_path(r"HKLM\Software\Fixture\Child"),
            (vec![], vec![]),
        );
        let provider = MemoryRegistry { keys };
        let mut options = registry_options(RegistryScanRoot {
            key_path: r"HKLM\Software\Fixture".into(),
            view: RegistryView::X64,
            evidence: strong_evidence(),
            shared_key: false,
            match_terms: vec![],
        });
        options.custom_exclusions = vec![r"HKLM\Software\Fixture\Child".into()];
        let report = scan_registry_roots(&provider, &options);
        assert_eq!(report.candidates.len(), 1);
        assert!(report.candidates[0].key_path.ends_with("fixture"));
        assert!(report.issues.is_empty(), "{:?}", report.issues);
        assert!(
            report
                .excluded_branches
                .iter()
                .any(|branch| branch.key_path.ends_with("child")),
            "{:?}",
            report.excluded_branches
        );
        assert!(
            automatic_cleanup_targets(&FileScanReport::default(), &report).is_empty(),
            "excluded descendant must block the recursive parent target"
        );
    }

    #[test]
    fn registry_depth_limit_propagates_incomplete_branch() {
        let mut keys = std::collections::BTreeMap::new();
        keys.insert(
            normalize_registry_path(r"HKLM\Software\Fixture"),
            (vec!["Child".into()], vec![]),
        );
        keys.insert(
            normalize_registry_path(r"HKLM\Software\Fixture\Child"),
            (vec![], vec![]),
        );
        let provider = MemoryRegistry { keys };
        let mut options = registry_options(RegistryScanRoot {
            key_path: r"HKLM\Software\Fixture".into(),
            view: RegistryView::X64,
            evidence: strong_evidence(),
            shared_key: false,
            match_terms: vec![],
        });
        options.max_depth = 0;
        let report = scan_registry_roots(&provider, &options);
        assert_eq!(report.candidates.len(), 1);
        assert!(
            report
                .issues
                .iter()
                .any(|issue| issue.detail.contains("depth limit")),
            "{:?}",
            report.issues
        );
        assert!(
            automatic_cleanup_targets(&FileScanReport::default(), &report).is_empty(),
            "depth-cut branch must not produce a recursive key target"
        );
    }

    struct WideValuesProvider {
        values: Vec<(String, String)>,
        cancel: Option<Arc<AtomicBool>>,
    }

    impl RegistryProvider for WideValuesProvider {
        fn subkeys(&self, _view: &RegistryView, _key_path: &str) -> Result<Vec<String>, String> {
            Ok(Vec::new())
        }

        fn values(
            &self,
            _view: &RegistryView,
            _key_path: &str,
        ) -> Result<Vec<(String, String)>, String> {
            if let Some(cancel) = &self.cancel {
                cancel.store(true, Ordering::Release);
            }
            Ok(self.values.clone())
        }
    }

    #[test]
    fn shared_registry_value_work_is_bounded_and_cancellable_mid_key() {
        let wide = (0..=MAX_REGISTRY_VALUES_PER_KEY)
            .map(|index| (format!("Owned{index}"), format!("Fixture{index}")))
            .collect::<Vec<_>>();
        let provider = WideValuesProvider {
            values: wide,
            cancel: None,
        };
        let report = scan_registry_roots(
            &provider,
            &registry_options(RegistryScanRoot {
                key_path: r"HKLM\Software\Shared".into(),
                view: RegistryView::X64,
                evidence: strong_evidence(),
                shared_key: true,
                match_terms: vec!["Fixture".into()],
            }),
        );
        assert!(report.truncated);
        assert!(report.candidates.is_empty());
        assert!(
            report
                .issues
                .iter()
                .any(|issue| issue.detail.contains("limit reached")),
            "{:?}",
            report.issues
        );

        let cancel = Arc::new(AtomicBool::new(false));
        let provider = WideValuesProvider {
            values: vec![("OwnedValue".into(), "Fixture".into())],
            cancel: Some(cancel.clone()),
        };
        let mut options = registry_options(RegistryScanRoot {
            key_path: r"HKLM\Software\Shared".into(),
            view: RegistryView::X64,
            evidence: strong_evidence(),
            shared_key: true,
            match_terms: vec!["Fixture".into()],
        });
        options.cancel_requested = Some(cancel);
        let report = scan_registry_roots(&provider, &options);
        assert!(report.cancelled);
        assert!(report.candidates.is_empty());
    }

    #[test]
    fn file_scan_handle_budget_is_explicit_and_keeps_hard_link_dedup() {
        let temp = tempfile::tempdir().unwrap();
        let install = temp.path().join("Fixture");
        std::fs::create_dir_all(&install).unwrap();
        std::fs::write(install.join("a.bin"), b"fixture").unwrap();
        std::fs::hard_link(install.join("a.bin"), install.join("b.bin")).unwrap();
        let options = FileScanOptions {
            roots: vec![FileScanRoot::owned_install_path(&install, "install key")],
            intensity: ScanIntensity::Safe,
            custom_exclusions: vec![],
            max_depth: 8,
            max_entries: 100,
            cancel_after_entries: None,
            cancel_requested: None,
        };
        let deduped = scan_file_roots_with_handle_budget(&options, 1, &|_| true);
        assert!(!deduped.truncated, "{:?}", deduped.issues);
        let files = deduped
            .candidates
            .iter()
            .filter(|candidate| !candidate.is_directory)
            .collect::<Vec<_>>();
        assert_eq!(files.len(), 2);
        assert_eq!(
            files
                .iter()
                .map(|candidate| candidate.logical_bytes)
                .sum::<u64>(),
            14
        );
        assert_eq!(total_reclaimable_bytes(&deduped), 7);

        std::fs::write(install.join("c.bin"), b"distinct").unwrap();
        let bounded = scan_file_roots_with_handle_budget(&options, 1, &|_| true);
        assert!(bounded.truncated);
        assert!(automatic_cleanup_targets(&bounded, &RegistryScanReport::default()).is_empty());
        assert!(
            file_cleanup_withheld_reason(&bounded)
                .is_some_and(|reason| reason.contains("too many files"))
        );
        assert_eq!(file_cleanup_withheld_reason(&deduped), None);
        assert!(
            bounded
                .issues
                .iter()
                .any(|issue| issue.detail.contains("handle budget")),
            "{:?}",
            bounded.issues
        );
        let files = bounded
            .candidates
            .iter()
            .filter(|candidate| !candidate.is_directory)
            .collect::<Vec<_>>();
        assert_eq!(
            files
                .iter()
                .filter(|candidate| candidate.reclaimable_bytes > 0)
                .count(),
            1,
            "{files:?}"
        );
    }

    #[test]
    fn registry_scan_cancellation_is_explicit() {
        let mut keys = std::collections::BTreeMap::new();
        keys.insert(
            normalize_registry_path(r"HKLM\Software\Fixture"),
            (vec!["Child".into()], vec![]),
        );
        keys.insert(
            normalize_registry_path(r"HKLM\Software\Fixture\Child"),
            (vec![], vec![]),
        );
        let provider = MemoryRegistry { keys };
        let mut options = registry_options(RegistryScanRoot {
            key_path: r"HKLM\Software\Fixture".into(),
            view: RegistryView::X64,
            evidence: strong_evidence(),
            shared_key: false,
            match_terms: vec![],
        });
        options.cancel_after_entries = Some(1);
        let report = scan_registry_roots(&provider, &options);
        assert!(report.cancelled);
    }
}
