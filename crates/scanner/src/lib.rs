pub mod forced;
pub mod review;

use same_file::Handle;
use serde::Serialize;
use std::collections::HashSet;
use std::path::{Path, PathBuf};
use std::sync::{
    Arc,
    atomic::{AtomicBool, Ordering},
};
use walkdir::WalkDir;
use wcleaner_core::{
    CandidateAssessment, CandidateDisposition, CleanupTarget, Confidence, EvidenceKind,
    OwnershipEvidence, RegistryView, ScanIntensity, assess_candidate_normalized,
    normalize_exclusions, normalize_path, path_is_within_normalized,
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

pub fn scan_file_roots(options: &FileScanOptions) -> FileScanReport {
    let mut report = FileScanReport::default();
    let mut seen_paths = HashSet::new();
    let mut seen_files = HashSet::new();
    let normalized_exclusions = normalize_exclusions(&options.custom_exclusions);
    let mut visited = 0usize;
    let mut roots = options.roots.clone();
    roots.sort_by_key(|root| normalize_path(&root.path.to_string_lossy()));

    'roots: for root in roots {
        let root_path = normalize_path(&root.path.to_string_lossy());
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
            if !seen_paths.insert(normalized.clone()) {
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
            let logical_bytes = if metadata.is_file() {
                metadata.len()
            } else {
                0
            };
            let mut reclaimable_bytes = 0;
            if metadata.is_file() {
                if logical_bytes == 0 {
                    reclaimable_bytes = 0;
                } else {
                    match Handle::from_path(path) {
                        Ok(handle) => {
                            if seen_files.insert(handle) {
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
            }
            let modified_unix_seconds = metadata.modified().ok().and_then(|modified| {
                modified
                    .duration_since(std::time::UNIX_EPOCH)
                    .ok()
                    .map(|duration| duration.as_secs())
            });
            let assessment = assess_candidate_normalized(
                &normalized,
                &root.evidence,
                &options.intensity,
                root.similar_name_only,
                root.shared_dependency,
                &normalized_exclusions,
            );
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

#[derive(Clone, Debug, Default, Serialize)]
pub struct RegistryScanReport {
    pub candidates: Vec<RegistryCandidate>,
    pub issues: Vec<RegistryScanIssue>,
    pub truncated: bool,
    pub cancelled: bool,
}

pub type RegistryKeyContents = (
    Result<Vec<String>, String>,
    Result<Vec<(String, String)>, String>,
);

pub trait RegistryProvider {
    fn subkeys(&self, view: &RegistryView, key_path: &str) -> Result<Vec<String>, String>;
    fn values(&self, view: &RegistryView, key_path: &str) -> Result<Vec<(String, String)>, String>;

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

enum RegistryContext {
    Parent,
    Incomplete,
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
        let normalized_terms = root
            .match_terms
            .iter()
            .map(|term| term.trim().to_ascii_lowercase())
            .filter(|term| !term.is_empty())
            .collect::<Vec<_>>();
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
                continue;
            }

            let (subkeys_result, values_result) = provider.key_contents(&root.view, &key_path);
            if values_result.is_err() || subkeys_result.is_err() {
                record_context(&root.view, &normalized, RegistryContext::Incomplete);
            }
            let key_accessible = values_result.is_ok() || subkeys_result.is_ok();
            let values = match values_result {
                Ok(values) => values,
                Err(error) => {
                    report.issues.push(RegistryScanIssue {
                        key_path: normalized.clone(),
                        detail: format!("values unavailable: {error}"),
                    });
                    Vec::new()
                }
            };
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
                for (name, data) in values {
                    if matches_any_term(&name, &normalized_terms)
                        || matches_any_term(&data, &normalized_terms)
                    {
                        let identity = format!(
                            "{:?}|{}|{}|value",
                            root.view,
                            normalized,
                            name.to_ascii_lowercase()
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
                }
            } else {
                let identity = format!("{:?}|{}|key", root.view, normalized);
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

/// Terms must already be trimmed, lowercased, and non-empty.
fn matches_any_term(value: &str, normalized_terms: &[String]) -> bool {
    let value = value.to_ascii_lowercase();
    normalized_terms.iter().any(|term| value.contains(term))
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

pub fn automatic_cleanup_targets(
    file_report: &FileScanReport,
    registry_report: &RegistryScanReport,
) -> Vec<CleanupTarget> {
    let mut targets = Vec::new();
    let selected_directories = file_report
        .candidates
        .iter()
        .filter(|candidate| {
            candidate.is_directory
                && candidate.assessment.disposition == CandidateDisposition::Candidate
        })
        .map(|candidate| candidate.path.trim_end_matches('\\'))
        .collect::<HashSet<_>>();
    for candidate in &file_report.candidates {
        if candidate.assessment.disposition != CandidateDisposition::Candidate {
            continue;
        }
        let covered_by_parent = !candidate.is_directory
            && candidate
                .path
                .match_indices('\\')
                .any(|(index, _)| selected_directories.contains(&candidate.path[..index]));
        if covered_by_parent {
            continue;
        }
        if candidate.is_directory {
            targets.push(CleanupTarget::Directory {
                path: candidate.path.clone(),
            });
        } else {
            targets.push(CleanupTarget::File {
                path: candidate.path.clone(),
            });
        }
    }

    let selected_keys = registry_report
        .candidates
        .iter()
        .filter(|candidate| {
            candidate.kind == RegistryCandidateKind::Key
                && candidate.assessment.disposition == CandidateDisposition::Candidate
        })
        .map(|candidate| candidate.key_path.trim_end_matches('\\').to_lowercase())
        .collect::<HashSet<_>>();
    for candidate in &registry_report.candidates {
        if candidate.assessment.disposition != CandidateDisposition::Candidate {
            continue;
        }
        let normalized_key = candidate.key_path.to_lowercase();
        let covered_by_parent = normalized_key
            .match_indices('\\')
            .any(|(index, _)| selected_keys.contains(&normalized_key[..index]));
        if covered_by_parent {
            continue;
        }
        match candidate.kind {
            RegistryCandidateKind::Key => targets.push(CleanupTarget::RegistryKey {
                path: candidate.key_path.clone(),
                view: candidate.view.clone(),
            }),
            RegistryCandidateKind::Value => {
                if let Some(value_name) = &candidate.value_name {
                    let parent_selected = selected_keys.contains(&normalized_key);
                    if !parent_selected {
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
    fn automatic_cleanup_targets_suppresses_descendants_and_manual_review() {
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
        };
        let targets = automatic_cleanup_targets(&files, &registry);
        assert_eq!(targets.len(), 2);
        assert!(matches!(targets[0], CleanupTarget::Directory { .. }));
        assert!(matches!(targets[1], CleanupTarget::RegistryKey { .. }));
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
