use wcleaner_core::{CandidateDisposition, CleanupTarget, is_protected_user_document_name};
use wcleaner_scanner::{FileCandidate, FileScanReport};

pub const DEFAULT_PATTERNS: [&str; 4] = ["*.tmp", "*.dmp", "*.chk", "~*.*"];

pub fn default_patterns() -> Vec<String> {
    DEFAULT_PATTERNS
        .iter()
        .map(|pattern| (*pattern).to_string())
        .collect()
}

/// Scan for a preview with the same `patterns`. Only files that can become
/// cleanup targets are opened, so a full Temp folder stays cheap to scan.
pub fn scan_junk_roots(
    options: &wcleaner_scanner::FileScanOptions,
    patterns: &[String],
) -> FileScanReport {
    let patterns = patterns
        .iter()
        .map(|pattern| wcleaner_exporters::WildcardPattern::parse(pattern))
        .collect::<Vec<_>>();
    wcleaner_scanner::scan_file_roots_identifying(options, &|path| {
        let path = path.to_string_lossy();
        let name = file_name(&path);
        patterns.iter().any(|pattern| pattern.matches(name))
    })
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum JunkPreviewSort {
    Size,
    Path,
}

#[derive(Clone, Debug, Default)]
pub struct JunkPreview {
    /// Pattern-matching regular files that survived hard protected-format and
    /// custom-exclusion filtering. Manual-review rows remain visible here, but
    /// are never part of `automatic_targets` or eligible byte totals.
    pub candidates: Vec<FileCandidate>,
    /// Exact regular-file targets eligible for the approved automatic cleanup
    /// path. This list is deliberately independent of display sorting.
    pub automatic_targets: Vec<CleanupTarget>,
    pub protected_documents_excluded: usize,
    pub review_logical_bytes: u64,
    pub review_reclaimable_bytes: u64,
    pub eligible_logical_bytes: u64,
    pub eligible_reclaimable_bytes: u64,
}

impl JunkPreview {
    pub fn automatic_candidate_count(&self) -> usize {
        self.automatic_targets.len()
    }

    pub fn manual_review_candidate_count(&self) -> usize {
        self.candidates
            .iter()
            .filter(|candidate| {
                candidate.assessment.disposition == CandidateDisposition::ManualReview
            })
            .count()
    }

    pub fn sort_candidates(&mut self, sort: JunkPreviewSort) {
        sort_junk_candidates(&mut self.candidates, sort);
    }
}

pub fn sort_junk_candidates(candidates: &mut [FileCandidate], sort: JunkPreviewSort) {
    match sort {
        JunkPreviewSort::Size => candidates.sort_by(|left, right| {
            right
                .reclaimable_bytes
                .cmp(&left.reclaimable_bytes)
                .then(right.logical_bytes.cmp(&left.logical_bytes))
                .then(left.path.cmp(&right.path))
        }),
        JunkPreviewSort::Path => candidates.sort_by(|left, right| left.path.cmp(&right.path)),
    }
}

/// Build the review and automatic execution sets for junk cleanup from one
/// file scan. Exact exclusion roots still participate in scanner ownership
/// policy; this function also applies exact and wildcard path exclusions here
/// so preview and cleanup enforce one shared policy: regular non-link files
/// only, include-pattern match, age filter, no protected personal
/// document/media/archive names, and automatic cleanup only for
/// policy-approved candidates.
pub fn build_junk_preview(
    report: &FileScanReport,
    patterns: &[String],
    exclusions: &[String],
    min_age_days: Option<u64>,
) -> JunkPreview {
    let mut preview = JunkPreview::default();
    let compiled_patterns = patterns
        .iter()
        .map(|pattern| wcleaner_exporters::WildcardPattern::parse(pattern))
        .collect::<Vec<_>>();
    let prepared_exclusions = prepare_junk_exclusions(exclusions);
    for candidate in &report.candidates {
        if !is_potential_regular_file(candidate) {
            continue;
        }
        let name = file_name(&candidate.path);
        if !compiled_patterns
            .iter()
            .any(|pattern| pattern.matches(name))
        {
            continue;
        }
        if !junk_candidate_meets_age(candidate, min_age_days) {
            continue;
        }
        if is_protected_user_document_name(name) {
            preview.protected_documents_excluded += 1;
            continue;
        }
        if candidate.assessment.disposition == CandidateDisposition::Excluded
            || junk_path_is_excluded_prepared(&candidate.path, &prepared_exclusions)
        {
            continue;
        }

        preview.review_logical_bytes += candidate.logical_bytes;
        preview.review_reclaimable_bytes += candidate.reclaimable_bytes;
        if candidate.assessment.disposition == CandidateDisposition::Candidate {
            preview.eligible_logical_bytes += candidate.logical_bytes;
            preview.eligible_reclaimable_bytes += candidate.reclaimable_bytes;
            preview.automatic_targets.push(CleanupTarget::JunkFile {
                path: candidate.path.clone(),
                size_bytes: candidate.logical_bytes,
                modified_unix_seconds: candidate.modified_unix_seconds,
            });
        }
        preview.candidates.push(candidate.clone());
    }
    preview.automatic_targets.sort_by(|left, right| {
        let left_path = match left {
            CleanupTarget::JunkFile { path, .. } => path,
            other => unreachable!("junk preview produced non-file target: {other:?}"),
        };
        let right_path = match right {
            CleanupTarget::JunkFile { path, .. } => path,
            other => unreachable!("junk preview produced non-file target: {other:?}"),
        };
        left_path.cmp(right_path)
    });
    preview.automatic_targets.dedup();
    preview
}

struct PreparedJunkExclusion {
    normalized: String,
    wildcard: Option<Vec<char>>,
}

fn prepare_junk_exclusions(exclusions: &[String]) -> Vec<PreparedJunkExclusion> {
    exclusions
        .iter()
        .map(|exclusion| {
            let normalized = normalize_junk_path(exclusion);
            let wildcard = (normalized.contains('*') || normalized.contains('?'))
                .then(|| normalized.chars().collect::<Vec<_>>());
            PreparedJunkExclusion {
                normalized,
                wildcard,
            }
        })
        .collect()
}

/// Return whether a candidate path is inside an exact exclusion root or is
/// covered by a wildcard path exclusion. Unlike the display-name wildcard
/// helper, path matching treats backslash as an ordinary separator rather
/// than an escape character; `*` and `?` cannot be literal characters in
/// Windows filenames.
pub fn junk_path_is_excluded(path: &str, exclusions: &[String]) -> bool {
    if exclusions.is_empty() {
        return false;
    }
    let prepared = prepare_junk_exclusions(exclusions);
    junk_path_is_excluded_prepared(path, &prepared)
}

fn junk_path_is_excluded_prepared(path: &str, exclusions: &[PreparedJunkExclusion]) -> bool {
    if exclusions.is_empty() {
        return false;
    }
    let normalized = normalize_junk_path(path);
    let path_chars = normalized.chars().collect::<Vec<_>>();
    exclusions
        .iter()
        .any(|exclusion| prepared_exclusion_matches(&normalized, &path_chars, exclusion))
}

fn prepared_exclusion_matches(
    path: &str,
    path_chars: &[char],
    exclusion: &PreparedJunkExclusion,
) -> bool {
    if exclusion.normalized.is_empty() {
        return false;
    }
    if path == exclusion.normalized
        || (path.len() > exclusion.normalized.len()
            && path.starts_with(&exclusion.normalized)
            && path.as_bytes()[exclusion.normalized.len()] == b'\\')
    {
        return true;
    }
    let Some(pattern) = &exclusion.wildcard else {
        return false;
    };
    if wildcard_path_matches_chars(pattern, path_chars) {
        return true;
    }
    // Exclusion patterns name directories. A pattern that exactly matches an
    // ancestor directory also excludes every file below that directory even
    // when the pattern itself does not consume the descendant separators.
    for (index, character) in path_chars.iter().enumerate() {
        if *character == '\\' && wildcard_path_matches_chars(pattern, &path_chars[..index]) {
            return true;
        }
    }
    false
}

fn normalize_junk_path(path: &str) -> String {
    let mut normalized = String::with_capacity(path.len());
    for character in path.chars() {
        if character == '/' {
            normalized.push('\\');
        } else {
            for lower in character.to_lowercase() {
                normalized.push(lower);
            }
        }
    }
    while normalized.ends_with('\\') {
        normalized.pop();
    }
    normalized
}

fn wildcard_path_matches_chars(pattern: &[char], text: &[char]) -> bool {
    let mut pattern_index = 0usize;
    let mut text_index = 0usize;
    let mut star_index = None;
    let mut star_text_index = 0usize;

    while text_index < text.len() {
        if pattern_index < pattern.len()
            && (pattern[pattern_index] == '?' || pattern[pattern_index] == text[text_index])
        {
            pattern_index += 1;
            text_index += 1;
        } else if pattern_index < pattern.len() && pattern[pattern_index] == '*' {
            star_index = Some(pattern_index);
            star_text_index = text_index;
            pattern_index += 1;
        } else if let Some(star) = star_index {
            pattern_index = star + 1;
            star_text_index += 1;
            text_index = star_text_index;
        } else {
            return false;
        }
    }
    while pattern_index < pattern.len() && pattern[pattern_index] == '*' {
        pattern_index += 1;
    }
    pattern_index == pattern.len()
}

pub fn junk_candidate_meets_age(candidate: &FileCandidate, min_age_days: Option<u64>) -> bool {
    let Some(days) = min_age_days else {
        return true;
    };
    if let Some(modified_unix_seconds) = candidate.modified_unix_seconds {
        let minimum_age_seconds = days.saturating_mul(24 * 60 * 60);
        let now_seconds = std::time::SystemTime::now()
            .duration_since(std::time::UNIX_EPOCH)
            .map(|duration| duration.as_secs())
            .unwrap_or(0);
        return modified_unix_seconds <= now_seconds
            && now_seconds - modified_unix_seconds >= minimum_age_seconds;
    }
    let minimum_age = std::time::Duration::from_secs(days.saturating_mul(24 * 60 * 60));
    let Ok(metadata) = std::fs::symlink_metadata(&candidate.path) else {
        return false;
    };
    let Ok(modified) = metadata.modified() else {
        return false;
    };
    modified
        .elapsed()
        .map(|age| age >= minimum_age)
        .unwrap_or(false)
}

fn is_potential_regular_file(candidate: &FileCandidate) -> bool {
    !candidate.is_directory && !candidate.is_link && candidate.logical_bytes > 0
}

fn file_name(path: &str) -> &str {
    path.rsplit(['/', '\\']).next().unwrap_or(path)
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::sync::atomic::{AtomicUsize, Ordering};
    use wcleaner_core::{CandidateAssessment, CandidateDisposition, normalize_path};
    use wcleaner_scanner::{FileScanOptions, FileScanRoot, scan_file_roots};

    struct RelativeFixtureDir {
        path: std::path::PathBuf,
    }

    impl RelativeFixtureDir {
        fn new() -> Self {
            static NEXT_ID: AtomicUsize = AtomicUsize::new(0);
            for _ in 0..100 {
                let id = NEXT_ID.fetch_add(1, Ordering::Relaxed);
                let path = std::path::PathBuf::from(format!(
                    "wcleaner-junk-test-{}-{id}",
                    std::process::id()
                ));
                match std::fs::create_dir(&path) {
                    Ok(()) => return Self { path },
                    Err(error) if error.kind() == std::io::ErrorKind::AlreadyExists => continue,
                    Err(error) => panic!("failed to create test fixture directory: {error}"),
                }
            }
            panic!("failed to allocate a unique test fixture directory")
        }
    }

    impl Drop for RelativeFixtureDir {
        fn drop(&mut self) {
            let _ = std::fs::remove_dir_all(&self.path);
        }
    }

    fn assessment(disposition: CandidateDisposition) -> CandidateAssessment {
        CandidateAssessment {
            disposition,
            reasons: Vec::new(),
        }
    }

    fn candidate(
        path: &str,
        logical_bytes: u64,
        disposition: CandidateDisposition,
    ) -> FileCandidate {
        FileCandidate {
            path: path.into(),
            is_directory: false,
            is_link: false,
            logical_bytes,
            reclaimable_bytes: logical_bytes,
            assessment: assessment(disposition),
            modified_unix_seconds: None,
        }
    }

    fn scan_fixture(root: &std::path::Path, exclusions: Vec<String>) -> FileScanReport {
        scan_file_roots(&FileScanOptions {
            roots: vec![FileScanRoot::owned_install_path(root, "junk test root")],
            intensity: wcleaner_core::ScanIntensity::Safe,
            custom_exclusions: exclusions,
            max_depth: 8,
            max_entries: 500,
            cancel_after_entries: None,
            cancel_requested: None,
        })
    }

    #[test]
    fn a_full_temp_folder_is_scanned_to_the_end_and_only_junk_is_opened() {
        let fixture = RelativeFixtureDir::new();
        let root = fixture.path.join("Fixture");
        let deep = root.join("a/b/c/d/e/f/g/h");
        std::fs::create_dir_all(&deep).unwrap();
        for index in 0..6_000 {
            std::fs::write(root.join(format!("{index:05}.js")), b"x").unwrap();
        }
        std::fs::write(deep.join("last.dmp"), b"junk").unwrap();
        std::fs::write(root.join("zz.tmp"), b"junk").unwrap();
        let options = FileScanOptions {
            roots: vec![FileScanRoot::owned_install_path(&root, "junk test root")],
            intensity: wcleaner_core::ScanIntensity::Safe,
            custom_exclusions: Vec::new(),
            max_depth: 16,
            max_entries: 250_000,
            cancel_after_entries: None,
            cancel_requested: None,
        };
        let report = scan_junk_roots(&options, &default_patterns());
        assert!(!report.truncated);
        assert_eq!(wcleaner_scanner::total_reclaimable_bytes(&report), 8);
        let kept = report
            .candidates
            .iter()
            .find(|candidate| candidate.path.ends_with("00000.js"))
            .unwrap();
        assert_eq!((kept.logical_bytes, kept.reclaimable_bytes), (1, 0));
        let preview = build_junk_preview(&report, &default_patterns(), &[], None);
        assert_eq!(preview.automatic_targets.len(), 2);
    }

    #[test]
    fn broad_pattern_preview_matches_eligible_files_and_bytes_exactly() {
        let fixture = RelativeFixtureDir::new();
        let root = fixture.path.join("Fixture");
        let nested_directory = root.join("folder.tmp");
        std::fs::create_dir_all(&nested_directory).unwrap();
        std::fs::write(root.join("large.tmp"), vec![7u8; 200]).unwrap();
        std::fs::write(root.join("mid.dmp"), vec![7u8; 9]).unwrap();
        std::fs::write(root.join("small.chk"), vec![7u8; 5]).unwrap();
        std::fs::write(nested_directory.join("inside.tmp"), vec![7u8; 7]).unwrap();
        std::fs::write(root.join("notes.docx"), vec![7u8; 17]).unwrap();
        std::fs::write(root.join("capture.txt"), vec![7u8; 3]).unwrap();

        let report = scan_fixture(&root, Vec::new());
        assert!(report.issues.is_empty(), "{:?}", report.issues);
        let mut preview = build_junk_preview(&report, &["*".into()], &[], None);

        let target_paths = preview
            .automatic_targets
            .iter()
            .map(|target| match target {
                CleanupTarget::JunkFile { path, .. } => path.clone(),
                other => panic!("junk cleanup produced a non-file target: {other:?}"),
            })
            .collect::<Vec<_>>();
        for expected in ["large.tmp", "mid.dmp", "small.chk", "inside.tmp"] {
            assert!(
                target_paths.iter().any(|path| path.ends_with(expected)),
                "{expected} missing from {target_paths:?}"
            );
        }
        assert_eq!(target_paths.len(), 4);
        assert!(
            !target_paths.iter().any(|path| {
                path.ends_with("folder.tmp")
                    || path.ends_with("notes.docx")
                    || path.ends_with("capture.txt")
            }),
            "{target_paths:?}"
        );
        assert_eq!(preview.protected_documents_excluded, 2);
        assert_eq!(preview.eligible_logical_bytes, 221);
        assert_eq!(preview.eligible_reclaimable_bytes, 221);
        assert_eq!(preview.review_logical_bytes, 221);
        assert_eq!(preview.review_reclaimable_bytes, 221);
        assert_eq!(preview.automatic_candidate_count(), 4);
        assert_eq!(preview.manual_review_candidate_count(), 0);
        assert_eq!(preview.candidates.len(), 4);

        preview.sort_candidates(JunkPreviewSort::Size);
        let sorted_sizes = preview
            .candidates
            .iter()
            .map(|candidate| candidate.reclaimable_bytes)
            .collect::<Vec<_>>();
        assert_eq!(sorted_sizes, vec![200, 9, 7, 5]);
        let mut expected_paths = preview
            .candidates
            .iter()
            .map(|candidate| candidate.path.clone())
            .collect::<Vec<_>>();
        expected_paths.sort();
        preview.sort_candidates(JunkPreviewSort::Path);
        let actual_paths = preview
            .candidates
            .iter()
            .map(|candidate| candidate.path.clone())
            .collect::<Vec<_>>();
        assert_eq!(actual_paths, expected_paths);

        for path in [
            root.join("large.tmp"),
            nested_directory.join("inside.tmp"),
            root.join("notes.docx"),
        ] {
            assert!(path.exists(), "read-only scan mutated {}", path.display());
        }
    }

    #[test]
    fn excluded_paths_are_not_previewed_or_targeted() {
        let fixture = RelativeFixtureDir::new();
        let root = fixture.path.join("Fixture");
        let excluded = root.join("excluded");
        std::fs::create_dir_all(&excluded).unwrap();
        std::fs::write(root.join("automatic.tmp"), vec![1u8; 11]).unwrap();
        std::fs::write(excluded.join("keep.tmp"), vec![2u8; 13]).unwrap();

        let exclusion = excluded.to_string_lossy().to_string();
        let report = scan_fixture(&root, vec![exclusion.clone()]);
        let preview = build_junk_preview(&report, &["*.tmp".into()], &[exclusion], None);

        assert_eq!(preview.candidates.len(), 1, "{:?}", preview.candidates);
        assert_eq!(preview.automatic_targets.len(), 1);
        assert_eq!(preview.eligible_logical_bytes, 11);
        assert_eq!(preview.eligible_reclaimable_bytes, 11);
        assert!(preview.automatic_targets.iter().all(|target| match target {
            CleanupTarget::JunkFile { path, .. } => path.ends_with("automatic.tmp"),
            _ => false,
        }));
        assert!(excluded.join("keep.tmp").exists());
    }

    #[test]
    fn wildcard_path_exclusions_apply_consistently_to_preview_and_targets() {
        let fixture = RelativeFixtureDir::new();
        let root = fixture.path.join("Fixture");
        let excluded = root.join("excluded-one");
        std::fs::create_dir_all(&excluded).unwrap();
        std::fs::write(root.join("automatic.tmp"), vec![1u8; 11]).unwrap();
        std::fs::write(excluded.join("keep.tmp"), vec![2u8; 13]).unwrap();
        let exclusion = root.join("excluded-*").to_string_lossy().to_string();

        // The core ownership policy treats exclusions as literal roots. This
        // wildcard therefore remains the junk module's responsibility, exactly
        // as it is when the same flags are passed to scan and clean.
        let report = scan_fixture(&root, vec![exclusion.clone()]);
        let preview = build_junk_preview(&report, &["*.tmp".into()], &[exclusion], None);

        assert_eq!(preview.candidates.len(), 1, "{:?}", preview.candidates);
        assert_eq!(preview.automatic_targets.len(), 1);
        assert_eq!(preview.eligible_reclaimable_bytes, 11);
        assert!(matches!(
            &preview.automatic_targets[0],
            CleanupTarget::JunkFile { path, .. } if path.ends_with("automatic.tmp")
        ));
    }

    #[test]
    fn junk_path_exclusions_treat_backslashes_as_separators_not_escapes() {
        assert!(junk_path_is_excluded(
            r"c:\fixture\excluded\keep.tmp",
            &[r"c:\fixture\excluded".into()]
        ));
        assert!(junk_path_is_excluded(
            r"c:/fixture/excluded-one/nested/keep.tmp",
            &[r"c:\fixture\excluded-?ne".into()]
        ));
        assert!(junk_path_is_excluded(
            r"c:\fixture\excluded-one\nested\keep.tmp",
            &[r"c:\fixture\excluded-*".into()]
        ));
        assert!(!junk_path_is_excluded(
            r"c:\fixture\other\keep.tmp",
            &[r"c:\fixture\excluded-*".into()]
        ));
        assert!(junk_path_is_excluded(
            r"c:\fixture\excluded\keep.tmp",
            &[r"c:\fixture\excluded\".into()]
        ));
        assert!(junk_path_is_excluded(
            r"c:\FIXTURE\Excluded\keep.tmp",
            &[r"c:\fixture\excluded".into()]
        ));
        assert!(!junk_path_is_excluded(
            r"c:\fixture\excluded2\keep.tmp",
            &[r"c:\fixture\excluded".into()]
        ));
        assert!(!junk_path_is_excluded(
            r"c:\fixture\excluded-ne\keep.tmp",
            &[r"c:\fixture\excluded-?ne".into()]
        ));
        assert!(!junk_path_is_excluded(
            r"c:\fixture\excluded-xxne\keep.tmp",
            &[r"c:\fixture\excluded-?ne".into()]
        ));
    }

    #[test]
    fn links_and_directories_are_never_eligible_even_with_file_like_bytes() {
        let mut link = candidate(
            r"fixture\redirected.tmp",
            42,
            CandidateDisposition::Candidate,
        );
        link.is_link = true;
        let mut directory = candidate(r"fixture\folder.tmp", 42, CandidateDisposition::Candidate);
        directory.is_directory = true;
        let file = candidate(r"fixture\real.tmp", 8, CandidateDisposition::Candidate);
        let report = FileScanReport {
            candidates: vec![link, directory, file],
            issues: Vec::new(),
            truncated: false,
            cancelled: false,
        };

        let preview = build_junk_preview(&report, &["*".into()], &[], None);

        assert_eq!(preview.candidates.len(), 1);
        assert_eq!(preview.automatic_targets.len(), 1);
        assert_eq!(preview.eligible_logical_bytes, 8);
        assert!(matches!(
            &preview.automatic_targets[0],
            CleanupTarget::JunkFile { path, .. } if path == r"fixture\real.tmp"
        ));
    }

    #[test]
    fn age_filter_uses_modification_time_before_preview_and_targets() {
        let temp = tempfile::tempdir().unwrap();
        let old = temp.path().join("old.tmp");
        let new = temp.path().join("new.tmp");
        std::fs::write(&old, b"old").unwrap();
        std::fs::write(&new, b"newer").unwrap();
        let old_file = std::fs::OpenOptions::new().write(true).open(&old).unwrap();
        old_file
            .set_modified(
                std::time::SystemTime::now() - std::time::Duration::from_secs(3 * 24 * 60 * 60),
            )
            .unwrap();
        let missing = temp.path().join("missing.tmp");
        let report = FileScanReport {
            candidates: vec![
                candidate(
                    &old.display().to_string(),
                    3,
                    CandidateDisposition::Candidate,
                ),
                candidate(
                    &new.display().to_string(),
                    5,
                    CandidateDisposition::Candidate,
                ),
                candidate(
                    &missing.display().to_string(),
                    7,
                    CandidateDisposition::Candidate,
                ),
            ],
            issues: Vec::new(),
            truncated: false,
            cancelled: false,
        };

        let preview = build_junk_preview(&report, &["*.tmp".into()], &[], Some(1));

        assert_eq!(preview.candidates.len(), 1, "{:?}", preview.candidates);
        assert_eq!(preview.automatic_targets.len(), 1);
        assert_eq!(preview.eligible_logical_bytes, 3);
        assert!(matches!(
            &preview.automatic_targets[0],
            CleanupTarget::JunkFile { path, .. } if path.ends_with("old.tmp")
        ));
    }

    #[test]
    fn manual_review_candidates_are_visible_but_not_eligible() {
        let review = candidate(
            r"c:\windows\temp\review.tmp",
            20,
            CandidateDisposition::ManualReview,
        );
        let automatic = candidate(r"fixture\automatic.tmp", 6, CandidateDisposition::Candidate);
        let report = FileScanReport {
            candidates: vec![review, automatic],
            issues: Vec::new(),
            truncated: false,
            cancelled: false,
        };

        let preview = build_junk_preview(&report, &["*.tmp".into()], &[], None);

        assert_eq!(preview.candidates.len(), 2);
        assert_eq!(preview.manual_review_candidate_count(), 1);
        assert_eq!(preview.review_logical_bytes, 26);
        assert_eq!(preview.review_reclaimable_bytes, 26);
        assert_eq!(preview.automatic_targets.len(), 1);
        assert_eq!(preview.eligible_logical_bytes, 6);
        assert_eq!(preview.eligible_reclaimable_bytes, 6);
    }

    #[test]
    fn default_patterns_are_conservative_and_stable() {
        assert_eq!(default_patterns(), vec!["*.tmp", "*.dmp", "*.chk", "~*.*"]);
    }

    #[test]
    fn scan_fixture_paths_are_policy_candidates_when_relative() {
        let fixture = RelativeFixtureDir::new();
        let root = fixture.path.join("Fixture");
        std::fs::create_dir_all(&root).unwrap();
        std::fs::write(root.join("one.tmp"), b"one").unwrap();
        let report = scan_fixture(&root, Vec::new());
        let normalized = normalize_path(&root.join("one.tmp").to_string_lossy());
        let candidate = report
            .candidates
            .iter()
            .find(|candidate| candidate.path == normalized)
            .unwrap();
        assert_eq!(
            candidate.assessment.disposition,
            CandidateDisposition::Candidate,
            "{:?}",
            candidate.assessment
        );
    }
}
