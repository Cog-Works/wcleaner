use serde::Serialize;
use std::path::{Path, PathBuf};
use wcleaner_core::{Confidence, EvidenceKind, OwnershipEvidence, normalize_path};

use super::{FileScanRoot, is_reparse_point};

#[derive(Clone, Copy, Debug, Eq, Ord, PartialEq, PartialOrd, Serialize)]
pub enum ForcedRemovalMatchKind {
    Directory,
    Executable,
    Shortcut,
    File,
}

#[derive(Clone, Debug, Serialize)]
pub struct ForcedRemovalNameMatch {
    pub path: PathBuf,
    pub kind: ForcedRemovalMatchKind,
    pub root: FileScanRoot,
}

#[derive(Clone, Debug, Default, Serialize)]
pub struct ForcedRemovalNameSearch {
    pub matches: Vec<ForcedRemovalNameMatch>,
    pub skipped_locations: Vec<String>,
}

pub fn validate_forced_exact_name(exact_name: &str) -> Result<(), String> {
    let trimmed = exact_name.trim();
    if trimmed.is_empty() || trimmed.chars().count() > 256 {
        return Err("forced-removal exact name must be 1-256 characters".into());
    }
    if trimmed.chars().any(char::is_control) {
        return Err("forced-removal exact name must not contain control characters".into());
    }
    if trimmed.contains('/') || trimmed.contains('\\') {
        return Err("forced-removal exact name must be a display/file name, not a path".into());
    }
    Ok(())
}

/// Find first-level exact-name filesystem remnants in caller-bounded search
/// locations. This is deliberately not a recursive machine-wide crawl: only a
/// matched child becomes a scan root, and similar names are never returned.
pub fn exact_name_filesystem_matches(
    exact_name: &str,
    search_locations: &[PathBuf],
) -> Result<ForcedRemovalNameSearch, String> {
    validate_forced_exact_name(exact_name)?;
    let needle = exact_name.trim().to_lowercase();
    let mut search = ForcedRemovalNameSearch::default();
    let mut seen_locations = std::collections::HashSet::new();
    let mut locations = search_locations.to_vec();
    locations.sort();
    for location in locations {
        if !seen_locations.insert(normalize_path(&location.to_string_lossy())) {
            continue;
        }
        let metadata = match std::fs::symlink_metadata(&location) {
            Ok(metadata) => metadata,
            Err(error) => {
                search
                    .skipped_locations
                    .push(format!("{} unavailable: {error}", location.display()));
                continue;
            }
        };
        if !metadata.is_dir() || is_reparse_point(&metadata) {
            search.skipped_locations.push(format!(
                "{} skipped: not a plain directory or redirected link",
                location.display()
            ));
            continue;
        }
        let children = match std::fs::read_dir(&location) {
            Ok(children) => children,
            Err(error) => {
                search
                    .skipped_locations
                    .push(format!("{} unreadable: {error}", location.display()));
                continue;
            }
        };
        for child in children {
            let child = match child {
                Ok(child) => child,
                Err(error) => {
                    search.skipped_locations.push(format!(
                        "{} child enumeration failed: {error}",
                        location.display()
                    ));
                    continue;
                }
            };
            let child_path = child.path();
            let child_name = child.file_name().to_string_lossy().to_lowercase();
            let extension = child_path
                .extension()
                .map(|extension| extension.to_string_lossy().to_lowercase());
            let executable_or_shortcut_stem =
                matches!(extension.as_deref(), Some("exe") | Some("lnk"))
                    && child_name
                        .rsplit_once('.')
                        .is_some_and(|(stem, _)| stem == needle);
            let exact_name_match = child_name == needle;
            if !exact_name_match && !executable_or_shortcut_stem {
                continue;
            }
            let metadata = match std::fs::symlink_metadata(&child_path) {
                Ok(metadata) => metadata,
                Err(error) => {
                    search.skipped_locations.push(format!(
                        "{} metadata unavailable: {error}",
                        child_path.display()
                    ));
                    continue;
                }
            };
            if is_reparse_point(&metadata) {
                search.skipped_locations.push(format!(
                    "{} skipped: exact match is a link or reparse point",
                    child_path.display()
                ));
                continue;
            }
            let is_directory = metadata.is_dir();
            if is_directory && !exact_name_match {
                continue;
            }
            let kind = if is_directory {
                ForcedRemovalMatchKind::Directory
            } else if extension.as_deref() == Some("exe") {
                ForcedRemovalMatchKind::Executable
            } else if extension.as_deref() == Some("lnk") {
                ForcedRemovalMatchKind::Shortcut
            } else {
                ForcedRemovalMatchKind::File
            };
            let confidence = match kind {
                ForcedRemovalMatchKind::Directory => Confidence::Medium,
                ForcedRemovalMatchKind::Executable
                | ForcedRemovalMatchKind::Shortcut
                | ForcedRemovalMatchKind::File => Confidence::Low,
            };
            search.matches.push(ForcedRemovalNameMatch {
                path: child_path.clone(),
                kind,
                root: FileScanRoot {
                    path: child_path,
                    evidence: vec![OwnershipEvidence {
                        kind: EvidenceKind::DisplayName,
                        detail: format!(
                            "exact unregistered {kind:?} name match in bounded first-level forced-removal search"
                        ),
                        confidence,
                    }],
                    similar_name_only: false,
                    shared_dependency: false,
                },
            });
        }
    }
    search.matches.sort_by(|left, right| {
        normalize_path(&left.path.to_string_lossy())
            .cmp(&normalize_path(&right.path.to_string_lossy()))
            .then(left.kind.cmp(&right.kind))
    });
    search.matches.dedup_by(|left, right| {
        normalize_path(&left.path.to_string_lossy())
            == normalize_path(&right.path.to_string_lossy())
    });
    search.skipped_locations.sort();
    search.skipped_locations.dedup();
    Ok(search)
}

pub fn matching_executable_parent(path: &Path) -> Option<PathBuf> {
    if path
        .extension()
        .is_none_or(|extension| !extension.eq_ignore_ascii_case("exe"))
    {
        return None;
    }
    let stem = path.file_stem()?.to_string_lossy().to_lowercase();
    let parent = path.parent()?;
    let parent_name = parent.file_name()?.to_string_lossy().to_lowercase();
    (parent_name == stem).then(|| parent.to_path_buf())
}
