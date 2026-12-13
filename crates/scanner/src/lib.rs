use same_file::Handle;
use serde::Serialize;
use std::collections::HashSet;
use std::path::{Path, PathBuf};
use walkdir::WalkDir;
use wcleaner_core::{
    CandidateAssessment, Confidence, EvidenceKind, OwnershipEvidence, ScanIntensity,
    assess_candidate, normalize_path,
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
}

#[derive(Clone, Debug, Serialize)]
pub struct FileCandidate {
    pub path: String,
    pub is_directory: bool,
    pub is_link: bool,
    pub logical_bytes: u64,
    pub reclaimable_bytes: u64,
    pub assessment: CandidateAssessment,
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
}

pub fn scan_file_roots(options: &FileScanOptions) -> FileScanReport {
    let mut report = FileScanReport::default();
    let mut seen_paths = HashSet::new();
    let mut seen_files = HashSet::new();
    let mut visited = 0usize;
    let mut roots = options.roots.clone();
    roots.sort_by_key(|root| normalize_path(&root.path.to_string_lossy()));

    'roots: for root in roots {
        let root_path = normalize_path(&root.path.to_string_lossy());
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

            let metadata = match std::fs::symlink_metadata(path) {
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
            let assessment = assess_candidate(
                &normalized,
                &root.evidence,
                &options.intensity,
                root.similar_name_only,
                root.shared_dependency,
                &options.custom_exclusions,
            );
            report.candidates.push(FileCandidate {
                path: normalized,
                is_directory,
                is_link,
                logical_bytes,
                reclaimable_bytes,
                assessment,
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

fn path_display(path: &Path) -> String {
    normalize_path(&path.to_string_lossy())
}

#[cfg(test)]
mod tests {
    use super::*;
    use wcleaner_core::CandidateDisposition;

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
                .map(|candidate| candidate.reclaimable_bytes)
                .sum::<u64>(),
            7
        );
        assert_eq!(total_reclaimable_bytes(&report), 7);
        assert!(report.issues.is_empty(), "{:?}", report.issues);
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
        });
        assert!(report.truncated);
        assert!(report.candidates.len() <= 2);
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
}
