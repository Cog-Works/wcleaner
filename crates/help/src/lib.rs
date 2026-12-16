use std::collections::BTreeSet;
use std::path::Path;

use serde::{Deserialize, Serialize};
use thiserror::Error;

pub const HELP_SCHEMA_VERSION: u32 = 1;

#[derive(Clone, Debug, Eq, PartialEq, Serialize, Deserialize)]
pub struct HelpTopic {
    pub topic_id: String,
    pub module: String,
    pub title: String,
    pub summary: String,
    pub document: String,
    pub keywords: Vec<String>,
    pub destructive: bool,
    pub requires_elevation: bool,
    pub cli_command: Option<String>,
}

#[derive(Clone, Debug, Eq, PartialEq, Serialize, Deserialize)]
pub struct HelpIndex {
    pub schema_version: u32,
    pub topics: Vec<HelpTopic>,
}

#[derive(Debug, Error)]
pub enum HelpError {
    #[error("invalid help index: {0}")]
    InvalidIndex(String),
    #[error("help document `{0}` does not exist")]
    MissingDocument(String),
    #[error(transparent)]
    Json(#[from] serde_json::Error),
}

const INDEX_JSON: &str = include_str!("../../../docs/help-topics.json");

pub fn document_text(path: &str) -> Option<&'static str> {
    // Every document referenced by the validated index. Index validation in
    // wcleaner-help rejects references outside docs/help/, so keying on the
    // repository-relative path is safe.
    Some(match path {
        "docs/help/backup-verification.md" => {
            include_str!("../../../docs/help/backup-verification.md")
        }
        "docs/help/browser-extension-review.md" => {
            include_str!("../../../docs/help/browser-extension-review.md")
        }
        "docs/help/browser-privacy-cleanup.md" => {
            include_str!("../../../docs/help/browser-privacy-cleanup.md")
        }
        "docs/help/command-line.md" => include_str!("../../../docs/help/command-line.md"),
        "docs/help/hunter-mode.md" => include_str!("../../../docs/help/hunter-mode.md"),
        "docs/help/irreversible-actions.md" => {
            include_str!("../../../docs/help/irreversible-actions.md")
        }
        "docs/help/junk-file-cleanup.md" => include_str!("../../../docs/help/junk-file-cleanup.md"),
        "docs/help/leftover-review.md" => include_str!("../../../docs/help/leftover-review.md"),
        "docs/help/licensing.md" => include_str!("../../../docs/help/licensing.md"),
        "docs/help/operation-recovery.md" => {
            include_str!("../../../docs/help/operation-recovery.md")
        }
        "docs/help/privacy-history-cleanup.md" => {
            include_str!("../../../docs/help/privacy-history-cleanup.md")
        }
        "docs/help/product-updates.md" => include_str!("../../../docs/help/product-updates.md"),
        "docs/help/programs-inventory.md" => {
            include_str!("../../../docs/help/programs-inventory.md")
        }
        "docs/help/restore-points.md" => include_str!("../../../docs/help/restore-points.md"),
        "docs/help/selective-restore.md" => include_str!("../../../docs/help/selective-restore.md"),
        "docs/help/standard-uninstall.md" => {
            include_str!("../../../docs/help/standard-uninstall.md")
        }
        "docs/help/startup-management.md" => {
            include_str!("../../../docs/help/startup-management.md")
        }
        "docs/help/startup-recovery.md" => include_str!("../../../docs/help/startup-recovery.md"),
        "docs/help/support-diagnostics.md" => {
            include_str!("../../../docs/help/support-diagnostics.md")
        }
        "docs/help/traced-programs.md" => include_str!("../../../docs/help/traced-programs.md"),
        "docs/help/windows-apps.md" => include_str!("../../../docs/help/windows-apps.md"),
        "docs/help/windows-tools.md" => include_str!("../../../docs/help/windows-tools.md"),
        _ => return None,
    })
}

impl HelpIndex {
    /// Installed help must not read untrusted local documents.
    pub fn embedded() -> Result<Self, HelpError> {
        let index = Self::from_json(INDEX_JSON.as_bytes())?;
        for topic in &index.topics {
            if document_text(&topic.document).is_none() {
                return Err(HelpError::MissingDocument(topic.document.clone()));
            }
        }
        Ok(index)
    }

    pub fn from_json(bytes: &[u8]) -> Result<Self, HelpError> {
        let index: HelpIndex = serde_json::from_slice(bytes)?;
        validate_help_index(&index)?;
        Ok(index)
    }

    pub fn for_module(&self, module: &str) -> Vec<&HelpTopic> {
        self.topics
            .iter()
            .filter(|topic| topic.module == module)
            .collect()
    }

    pub fn search(&self, text: &str) -> Vec<&HelpTopic> {
        let needles = text
            .split_whitespace()
            .map(str::to_lowercase)
            .collect::<Vec<_>>();
        self.topics
            .iter()
            .filter(|topic| {
                let searchable = format!(
                    "{} {} {} {} {}",
                    topic.topic_id,
                    topic.module,
                    topic.title,
                    topic.summary,
                    topic.keywords.join(" ")
                )
                .to_lowercase();
                needles.iter().all(|needle| searchable.contains(needle))
            })
            .collect()
    }

    pub fn validate_documents(&self, repository_root: &Path) -> Result<(), HelpError> {
        for topic in &self.topics {
            if !repository_root.join(&topic.document).is_file() {
                return Err(HelpError::MissingDocument(topic.document.clone()));
            }
        }
        Ok(())
    }
}

pub fn validate_help_index(index: &HelpIndex) -> Result<(), HelpError> {
    let invalid = |detail: &str| HelpError::InvalidIndex(detail.into());
    if index.schema_version != HELP_SCHEMA_VERSION {
        return Err(invalid("unsupported help schema"));
    }
    if index.topics.len() < 12 {
        return Err(invalid("help index must cover at least twelve topics"));
    }
    let mut ids = BTreeSet::new();
    let mut modules = BTreeSet::new();
    for topic in &index.topics {
        if !ids.insert(topic.topic_id.clone()) {
            return Err(invalid("duplicate help topic id"));
        }
        if topic.topic_id.trim().is_empty()
            || topic.module.trim().is_empty()
            || topic.title.trim().is_empty()
            || topic.summary.trim().is_empty()
            || topic.document.trim().is_empty()
            || topic.keywords.is_empty()
        {
            return Err(invalid(
                "help topics require id, module, title, summary, document, and keywords",
            ));
        }
        if topic.document.starts_with('/')
            || topic.document.contains("..")
            || !topic.document.ends_with(".md")
        {
            return Err(invalid(
                "help document must be a repository-relative markdown path",
            ));
        }
        if topic
            .keywords
            .iter()
            .any(|keyword| keyword.trim().is_empty())
        {
            return Err(invalid("help keywords must be non-empty"));
        }
        modules.insert(topic.module.clone());
    }
    if modules.len() < 10 {
        return Err(invalid("help index must span at least ten modules"));
    }
    if !index.topics.iter().any(|topic| topic.destructive) {
        return Err(invalid(
            "help index must include destructive-action guidance",
        ));
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;

    fn repository_index() -> HelpIndex {
        let path =
            std::path::Path::new(env!("CARGO_MANIFEST_DIR")).join("../../docs/help-topics.json");
        HelpIndex::from_json(&std::fs::read(path).unwrap()).unwrap()
    }

    #[test]
    fn checked_in_help_index_is_valid_and_links_existing_documents() {
        let index = repository_index();
        let root = std::path::Path::new(env!("CARGO_MANIFEST_DIR")).join("../..");
        index.validate_documents(&root).unwrap();
        assert!(index.topics.len() >= 18);
    }

    #[test]
    fn all_installed_help_guides_are_embedded() {
        let index = HelpIndex::embedded().unwrap();
        assert!(
            index
                .topics
                .iter()
                .all(|topic| document_text(&topic.document).is_some())
        );
        assert!(document_text("../selective-restore.md").is_none());
    }

    #[test]
    fn contextual_lookup_and_search_are_deterministic() {
        let index = repository_index();
        assert!(!index.for_module("backup-manager").is_empty());
        assert!(index.search("restore backup").len() >= 2);
        assert!(
            index
                .search("erase irreversible")
                .iter()
                .any(|topic| topic.destructive)
        );
        assert!(index.search("definitely-not-a-topic").is_empty());
    }
}
