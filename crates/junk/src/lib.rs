use wcleaner_core::{CandidateDisposition, CleanupTarget, is_protected_user_document_name};
use wcleaner_scanner::{FileCandidate, FileScanReport};

pub const DEFAULT_PATTERNS: [&str; 4] = ["*.tmp", "*.dmp", "*.chk", "~*.*"];

pub fn default_patterns() -> Vec<String> {
    DEFAULT_PATTERNS
        .iter()
        .map(|pattern| (*pattern).to_string())
        .collect()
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
    let compiled_patterns = patterns
        .iter()
        .map(|pattern| CompiledNamePattern::compile(pattern))
        .collect::<Vec<_>>();
    let compiled_exclusions = CompiledExclusions::compile(exclusions);
    let mut preview = JunkPreview::default();
    if compiled_patterns.is_empty() {
        return preview;
    }
    let mut lower_name = Vec::new();
    let mut path_scratch = String::new();
    let mut path_chars = Vec::new();
    for candidate in &report.candidates {
        if !is_potential_regular_file(candidate) {
            continue;
        }
        let name = file_name(&candidate.path);
        lower_name.clear();
        lower_name.extend(name.to_lowercase().chars());
        if !compiled_patterns
            .iter()
            .any(|pattern| pattern.matches(&lower_name))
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
            || compiled_exclusions.is_excluded(&candidate.path, &mut path_scratch, &mut path_chars)
        {
            continue;
        }

        preview.review_logical_bytes += candidate.logical_bytes;
        preview.review_reclaimable_bytes += candidate.reclaimable_bytes;
        if candidate.assessment.disposition == CandidateDisposition::Candidate {
            preview.eligible_logical_bytes += candidate.logical_bytes;
            preview.eligible_reclaimable_bytes += candidate.reclaimable_bytes;
            preview.automatic_targets.push(CleanupTarget::File {
                path: candidate.path.clone(),
            });
        }
        preview.candidates.push(candidate.clone());
    }
    preview.automatic_targets.sort_by(|left, right| {
        let left_path = match left {
            CleanupTarget::File { path } => path,
            other => unreachable!("junk preview produced non-file target: {other:?}"),
        };
        let right_path = match right {
            CleanupTarget::File { path } => path,
            other => unreachable!("junk preview produced non-file target: {other:?}"),
        };
        left_path.cmp(right_path)
    });
    preview.automatic_targets.dedup();
    preview
}

/// Return whether a candidate path is inside an exact exclusion root or is
/// covered by a wildcard path exclusion. Unlike the display-name wildcard
/// helper, path matching treats backslash as an ordinary separator rather
/// than an escape character; `*` and `?` cannot be literal characters in
/// Windows filenames.
pub fn junk_path_is_excluded(path: &str, exclusions: &[String]) -> bool {
    let compiled = CompiledExclusions::compile(exclusions);
    let mut path_scratch = String::new();
    let mut path_chars = Vec::new();
    compiled.is_excluded(path, &mut path_scratch, &mut path_chars)
}

#[derive(Clone, Copy, Debug)]
enum NameToken {
    Literal(char),
    AnySingle,
    AnyMany,
}

struct CompiledNamePattern {
    tokens: Vec<NameToken>,
}

impl CompiledNamePattern {
    fn compile(pattern: &str) -> Self {
        let mut tokens = Vec::new();
        let mut escaped = false;
        for character in pattern.to_lowercase().chars() {
            if escaped {
                tokens.push(NameToken::Literal(character));
                escaped = false;
            } else if character == '\\' {
                escaped = true;
            } else if character == '*' {
                tokens.push(NameToken::AnyMany);
            } else if character == '?' {
                tokens.push(NameToken::AnySingle);
            } else {
                tokens.push(NameToken::Literal(character));
            }
        }
        if escaped {
            tokens.push(NameToken::Literal('\\'));
        }
        Self { tokens }
    }

    fn matches(&self, text: &[char]) -> bool {
        let mut pattern_index = 0usize;
        let mut text_index = 0usize;
        let mut star_index = None;
        let mut star_text_index = 0usize;

        while text_index < text.len() {
            match self.tokens.get(pattern_index) {
                Some(NameToken::Literal(expected)) if *expected == text[text_index] => {
                    pattern_index += 1;
                    text_index += 1;
                }
                Some(NameToken::AnySingle) => {
                    pattern_index += 1;
                    text_index += 1;
                }
                Some(NameToken::AnyMany) => {
                    star_index = Some(pattern_index);
                    star_text_index = text_index;
                    pattern_index += 1;
                }
                _ => {
                    let Some(star) = star_index else {
                        return false;
                    };
                    pattern_index = star + 1;
                    star_text_index += 1;
                    text_index = star_text_index;
                }
            }
        }
        while matches!(self.tokens.get(pattern_index), Some(NameToken::AnyMany)) {
            pattern_index += 1;
        }
        pattern_index == self.tokens.len()
    }
}

#[derive(Clone, Copy, Debug)]
enum PathToken {
    Literal(char),
    AnySingle,
    AnyMany,
}

fn compile_path_tokens(pattern: &str) -> Vec<PathToken> {
    pattern
        .chars()
        .map(|character| match character {
            '*' => PathToken::AnyMany,
            '?' => PathToken::AnySingle,
            _ => PathToken::Literal(character),
        })
        .collect()
}

fn path_tokens_match(tokens: &[PathToken], text: &[char]) -> bool {
    let mut pattern_index = 0usize;
    let mut text_index = 0usize;
    let mut star_index = None;
    let mut star_text_index = 0usize;

    while text_index < text.len() {
        match tokens.get(pattern_index) {
            Some(PathToken::Literal(expected)) if *expected == text[text_index] => {
                pattern_index += 1;
                text_index += 1;
            }
            Some(PathToken::AnySingle) => {
                pattern_index += 1;
                text_index += 1;
            }
            Some(PathToken::AnyMany) => {
                star_index = Some(pattern_index);
                star_text_index = text_index;
                pattern_index += 1;
            }
            _ => {
                let Some(star) = star_index else {
                    return false;
                };
                pattern_index = star + 1;
                star_text_index += 1;
                text_index = star_text_index;
            }
        }
    }
    while matches!(tokens.get(pattern_index), Some(PathToken::AnyMany)) {
        pattern_index += 1;
    }
    pattern_index == tokens.len()
}

struct CompiledExclusion {
    normalized: String,
    tokens: Vec<PathToken>,
    has_wildcard: bool,
}

struct CompiledExclusions {
    patterns: Vec<CompiledExclusion>,
}

impl CompiledExclusions {
    fn compile(exclusions: &[String]) -> Self {
        let mut patterns = Vec::new();
        for exclusion in exclusions {
            let normalized = normalize_junk_path(exclusion);
            if normalized.is_empty() {
                continue;
            }
            let has_wildcard = normalized.contains('*') || normalized.contains('?');
            let tokens = if has_wildcard {
                compile_path_tokens(&normalized)
            } else {
                Vec::new()
            };
            patterns.push(CompiledExclusion {
                normalized,
                tokens,
                has_wildcard,
            });
        }
        Self { patterns }
    }

    fn is_excluded(
        &self,
        path: &str,
        path_scratch: &mut String,
        path_chars: &mut Vec<char>,
    ) -> bool {
        if self.patterns.is_empty() {
            return false;
        }
        normalize_junk_path_into(path, path_scratch);
        let needs_chars = self.patterns.iter().any(|pattern| pattern.has_wildcard);
        if needs_chars {
            path_chars.clear();
            path_chars.extend(path_scratch.chars());
        }
        self.patterns.iter().any(|exclusion| {
            if exclusion.has_wildcard {
                if path_tokens_match(&exclusion.tokens, path_chars) {
                    return true;
                }
                // Exclusion patterns name directories. A pattern that matches
                // an ancestor directory also excludes every file below it.
                for (index, character) in path_chars.iter().enumerate() {
                    if *character == '\\'
                        && path_tokens_match(&exclusion.tokens, &path_chars[..index])
                    {
                        return true;
                    }
                }
                false
            } else {
                let path = path_scratch.as_str();
                path == exclusion.normalized
                    || path
                        .strip_prefix(&exclusion.normalized)
                        .is_some_and(|rest| rest.starts_with('\\'))
            }
        })
    }
}

fn normalize_junk_path(path: &str) -> String {
    let mut normalized = String::new();
    normalize_junk_path_into(path, &mut normalized);
    normalized
}

fn normalize_junk_path_into(path: &str, out: &mut String) {
    out.clear();
    out.push_str(&path.replace('/', "\\").to_lowercase());
    let trimmed = out.trim_end_matches('\\').len();
    out.truncate(trimmed);
}

pub fn junk_candidate_meets_age(candidate: &FileCandidate, min_age_days: Option<u64>) -> bool {
    let Some(days) = min_age_days else {
        return true;
    };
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
                CleanupTarget::File { path } => path.clone(),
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
            CleanupTarget::File { path } => path.ends_with("automatic.tmp"),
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
            CleanupTarget::File { path } if path.ends_with("automatic.tmp")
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
            CleanupTarget::File { path } if path == r"fixture\real.tmp"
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
            CleanupTarget::File { path } if path.ends_with("old.tmp")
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

    #[test]
    fn compiled_name_patterns_preserve_exporter_wildcard_semantics() {
        let patterns = [
            "*.tmp",
            "~*.*",
            "a?c",
            r"foo\*bar",
            r"foo\\bar",
            "*.TMP",
            "İ*",
            "?",
            r"*\?",
            r"trail\",
        ];
        let texts = [
            "a.tmp",
            "A.TMP",
            "~x.y",
            "abc",
            "foo*bar",
            r"foo\bar",
            "foo\u{130}b",
            "FOO*bar",
            "",
            "q",
            "trail\\",
        ];
        for pattern in patterns {
            let compiled = CompiledNamePattern::compile(pattern);
            for text in texts {
                let lowered = text.to_lowercase().chars().collect::<Vec<_>>();
                assert_eq!(
                    compiled.matches(&lowered),
                    wcleaner_exporters::wildcard_matches(pattern, text),
                    "pattern={pattern:?} text={text:?}"
                );
            }
        }
    }

    #[test]
    fn compiled_filters_keep_scope_results_stable_across_pattern_counts() {
        let report = FileScanReport {
            candidates: vec![
                candidate(r"c:\root\a.tmp", 3, CandidateDisposition::Candidate),
                candidate(
                    r"c:\root\nested\deep\report.TMP",
                    5,
                    CandidateDisposition::Candidate,
                ),
                candidate(
                    r"c:\root\excluded-one\skip.tmp",
                    7,
                    CandidateDisposition::Candidate,
                ),
                candidate(r"c:\root\keep.docx", 9, CandidateDisposition::Candidate),
                candidate(r"c:\root\photo.jpg", 13, CandidateDisposition::Candidate),
                candidate(
                    r"c:\root\review.dmp",
                    11,
                    CandidateDisposition::ManualReview,
                ),
            ],
            issues: Vec::new(),
            truncated: false,
            cancelled: false,
        };
        let exclusions = vec![r"c:\root\excluded-*".to_string()];
        let mut one = vec![
            "*.tmp".to_string(),
            "*.dmp".to_string(),
            "*.docx".to_string(),
            "*.jpg".to_string(),
        ];
        let preview_one = build_junk_preview(&report, &one, &exclusions, None);
        for extra in 0..18 {
            one.push(format!("nomatch-{extra}.zzz"));
        }
        let preview_twenty = build_junk_preview(&report, &one, &exclusions, None);
        for extra in 18..98 {
            one.push(format!("nomatch-{extra}.zzz"));
        }
        let preview_hundred = build_junk_preview(&report, &one, &exclusions, None);

        for preview in [&preview_twenty, &preview_hundred] {
            assert_eq!(
                preview
                    .candidates
                    .iter()
                    .map(|candidate| candidate.path.as_str())
                    .collect::<Vec<_>>(),
                preview_one
                    .candidates
                    .iter()
                    .map(|candidate| candidate.path.as_str())
                    .collect::<Vec<_>>()
            );
            assert_eq!(preview.automatic_targets, preview_one.automatic_targets);
            assert_eq!(
                preview.eligible_logical_bytes,
                preview_one.eligible_logical_bytes
            );
            assert_eq!(
                preview.eligible_reclaimable_bytes,
                preview_one.eligible_reclaimable_bytes
            );
            assert_eq!(
                preview.review_logical_bytes,
                preview_one.review_logical_bytes
            );
            assert_eq!(
                preview.review_reclaimable_bytes,
                preview_one.review_reclaimable_bytes
            );
            assert_eq!(preview.protected_documents_excluded, 2);
        }
        assert_eq!(
            preview_one.candidates.len(),
            3,
            "{:?}",
            preview_one.candidates
        );
        assert_eq!(preview_one.eligible_logical_bytes, 8);
        assert_eq!(preview_one.review_logical_bytes, 19);
        assert!(preview_one.candidates.iter().all(|candidate| {
            !candidate.path.ends_with("skip.tmp")
                && !candidate.path.ends_with("keep.docx")
                && !candidate.path.ends_with("photo.jpg")
        }));
    }
}
