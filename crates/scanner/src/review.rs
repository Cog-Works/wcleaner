//! Read-only, explicit selection over real scan results. Nothing here executes a plan.
use super::{
    FileScanOptions, FileScanRoot, RegistryCandidateKind, RegistryContext, RegistryProvider,
    RegistryScanOptions, RegistryScanRoot, scan_file_roots, scan_registry_with_context,
};
use std::{
    cmp::Reverse,
    collections::HashSet,
    sync::{
        Arc,
        atomic::{AtomicBool, Ordering},
    },
};
use wcleaner_core::{
    AccountScope, Approval, CandidateAssessment, CandidateDisposition, CandidateReason,
    CleanupTarget, Confidence, EvidenceKind, Module, OperationPlan, RegistryView, ReviewedSource,
    ScanIntensity, normalize_path,
};

const FOLDER: &str = "Folder · context only";
const EMPTIED_FOLDER: &str = "Folder · removed once it is empty";
const KEY_WITH_SUBKEYS: &str = "Key · context only";

#[derive(Clone, Debug)]
pub struct ReviewOptions {
    pub scope: AccountScope,
    pub intensity: ScanIntensity,
    pub exclusions: Vec<String>,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Tree {
    Registry,
    Files,
}

pub struct Item {
    pub path: String,
    pub parent: String,
    pub name: String,
    pub assessment: CandidateAssessment,
    pub context: &'static str,
    pub logical_bytes: u64,
    target: Option<CleanupTarget>,
    /// The key itself, when its subkeys have to be removed first.
    after_subkeys: Option<CleanupTarget>,
    selected: bool,
}

impl Item {
    pub fn selectable(&self) -> bool {
        self.target.is_some()
    }

    /// A folder that goes by itself after everything in it was removed.
    pub fn follows_its_contents(&self) -> bool {
        self.context == EMPTIED_FOLDER
            && self.assessment.disposition == CandidateDisposition::Candidate
    }

    pub fn selected(&self) -> bool {
        self.selected
    }
}

pub struct Review {
    options: ReviewOptions,
    files: Vec<Item>,
    registry: Vec<Item>,
    notices: Vec<String>,
    uninstalled_roots: Vec<String>,
    approved: Option<(OperationPlan, Approval)>,
}

impl Review {
    pub fn new(options: ReviewOptions) -> Self {
        Self {
            options,
            files: vec![],
            registry: vec![],
            notices: vec![],
            uninstalled_roots: vec![],
            approved: None,
        }
    }

    pub fn options(&self) -> &ReviewOptions {
        &self.options
    }

    /// Changing any scan input discards even an already approved snapshot.
    pub fn reset(&mut self, options: ReviewOptions) {
        *self = Self::new(options);
    }

    pub fn cancel(&mut self) {
        self.reset(self.options.clone());
    }

    pub fn scan(
        &mut self,
        files: Vec<FileScanRoot>,
        registry: Vec<RegistryScanRoot>,
        provider: &dyn RegistryProvider,
        cancel: Arc<AtomicBool>,
    ) {
        self.cancel();
        let files = scan_file_roots(&FileScanOptions {
            roots: files,
            intensity: self.options.intensity.clone(),
            custom_exclusions: self.options.exclusions.clone(),
            max_depth: 32,
            max_entries: 25_000,
            cancel_after_entries: None,
            cancel_requested: Some(cancel.clone()),
        });
        let mut branches = HashSet::new();
        let mut incomplete = HashSet::new();
        let registry = scan_registry_with_context(
            provider,
            &RegistryScanOptions {
                roots: registry,
                intensity: self.options.intensity.clone(),
                custom_exclusions: self.options.exclusions.clone(),
                max_depth: 32,
                max_entries: 25_000,
                cancel_after_entries: None,
                cancel_requested: Some(cancel.clone()),
            },
            |view, path, context| {
                let set = match context {
                    RegistryContext::Parent => &mut branches,
                    RegistryContext::Incomplete => &mut incomplete,
                };
                set.insert((*view == RegistryView::X64, path.to_owned()));
            },
        );
        if files.cancelled || registry.cancelled || cancel.load(Ordering::Acquire) {
            self.notices
                .push("Scan cancelled. Results discarded.".into());
            return;
        }
        if files.truncated || registry.truncated {
            self.notices
                .push("Entry limit reached. Results are incomplete.".into());
            return;
        }

        let mut unavailable = HashSet::new();
        for issue in files.issues {
            self.notices
                .push(format!("{}: {}", issue.path, issue.detail));
            unavailable.insert(issue.path);
        }
        for candidate in files.candidates {
            let (parent, name) = split_path(&candidate.path);
            let context = if candidate.is_directory {
                FOLDER
            } else if candidate.is_link || unavailable.contains(&candidate.path) {
                "Link or unreadable file · skipped"
            } else {
                "File"
            };
            let eligible = !candidate.is_directory
                && !candidate.is_link
                && !unavailable.contains(&candidate.path)
                && candidate.assessment.disposition == CandidateDisposition::Candidate;
            self.files.push(Item {
                path: candidate.path.clone(),
                parent,
                name,
                context,
                assessment: candidate.assessment,
                logical_bytes: candidate.logical_bytes,
                target: eligible.then_some(CleanupTarget::File {
                    path: candidate.path,
                }),
                after_subkeys: None,
                selected: false,
            });
        }

        for issue in registry.issues {
            self.notices
                .push(format!("{}: {}", issue.key_path, issue.detail));
        }
        for mut candidate in registry.candidates {
            // Shared startup roots match publisher and display-name substrings too.
            // Lowering the scan threshold cannot turn these into proof of ownership.
            if candidate.shared_parent
                && candidate.assessment.disposition == CandidateDisposition::Candidate
                && !candidate.assessment.reasons.iter().any(|reason| {
                    matches!(
                        reason,
                        CandidateReason::Evidence {
                            kind: EvidenceKind::ProductId,
                            confidence: Confidence::High,
                            ..
                        }
                    )
                })
            {
                candidate.assessment.disposition = CandidateDisposition::ManualReview;
                candidate
                    .assessment
                    .reasons
                    .push(CandidateReason::SharedDependency);
            }
            let path = candidate.key_path;
            let view = candidate.view;
            let identity = (view == RegistryView::X64, path.clone());
            let mut after_subkeys = None;
            let (parent, name, context, target) = match candidate.kind {
                RegistryCandidateKind::Value => {
                    let Some(value_name) = candidate.value_name else {
                        continue;
                    };
                    (
                        format!("{view:?} · {path}"),
                        value_name.clone(),
                        "Value · shared parent",
                        Some(CleanupTarget::RegistryValue {
                            key_path: path.clone(),
                            value_name,
                            view,
                        }),
                    )
                }
                RegistryCandidateKind::Key => {
                    let (parent, name) = split_path(&path);
                    let branch = branches.contains(&identity);
                    let context = if branch {
                        KEY_WITH_SUBKEYS
                    } else {
                        "Key including its values"
                    };
                    let parent = format!("{view:?} · {parent}");
                    let key = CleanupTarget::RegistryKey {
                        path: path.clone(),
                        view,
                    };
                    let target = if branch {
                        after_subkeys = Some(key);
                        None
                    } else {
                        Some(key)
                    };
                    (parent, name, context, target)
                }
            };
            let unreadable = incomplete.contains(&identity);
            let eligible =
                !unreadable && candidate.assessment.disposition == CandidateDisposition::Candidate;
            self.registry.push(Item {
                path,
                parent,
                name,
                logical_bytes: 0,
                context: if unreadable {
                    "Incomplete key · skipped"
                } else {
                    context
                },
                target: target.filter(|_| eligible),
                after_subkeys: after_subkeys.filter(|_| eligible),
                assessment: candidate.assessment,
                selected: false,
            });
        }
    }

    /// The program is gone, so its items are bound to the folder or key they
    /// were found under. Call this after the scan and before the identities.
    pub fn set_uninstalled_roots(&mut self, roots: Vec<String>) {
        self.uninstalled_roots = roots.iter().map(|root| normalize_path(root)).collect();
        for item in &mut self.files {
            if item.context == FOLDER {
                item.context = EMPTIED_FOLDER;
            }
        }
        for item in &mut self.registry {
            if let Some(key) = item.after_subkeys.take() {
                item.context = "Key including its values · removed after its subkeys";
                item.target = Some(key);
            }
        }
    }

    /// Nothing in this review may be selected, for one shared reason.
    pub fn lock(&mut self, reason: &'static str) {
        self.approved = None;
        for item in self.files.iter_mut().chain(&mut self.registry) {
            item.selected = false;
            if item.target.take().is_some() || item.follows_its_contents() {
                item.context = reason;
            }
        }
    }

    /// Bind identity during the background scan, before any selection or consent.
    pub fn capture_identities(
        &mut self,
        owner_sha256: &str,
        mut capture: impl FnMut(&CleanupTarget) -> Result<ReviewedSource, String>,
    ) {
        self.approved = None;
        for item in self.files.iter_mut().chain(&mut self.registry) {
            item.selected = false;
            let Some(target) = item.target.take() else {
                continue;
            };
            match capture(&target) {
                Ok(source) => {
                    let path = normalize_path(&item.path);
                    let uninstalled_root = self
                        .uninstalled_roots
                        .iter()
                        .find(|root| wcleaner_core::path_is_within_normalized(&path, root))
                        .cloned();
                    item.target = Some(CleanupTarget::ReviewedLeftover {
                        owner_sha256: owner_sha256.into(),
                        source,
                        uninstalled_root,
                    })
                }
                Err(error) => {
                    item.context = "Identity unavailable · skipped";
                    self.notices.push(format!("{}: {error}", item.path));
                }
            }
        }
    }

    pub fn notices(&self) -> &[String] {
        &self.notices
    }

    pub fn items(&self, tree: Tree) -> &[Item] {
        match tree {
            Tree::Registry => &self.registry,
            Tree::Files => &self.files,
        }
    }

    /// None applies to all eligible leaves in this tree only.
    pub fn select(&mut self, tree: Tree, index: Option<usize>, selected: bool) {
        let items = match tree {
            Tree::Registry => &mut self.registry,
            Tree::Files => &mut self.files,
        };
        for (i, item) in items.iter_mut().enumerate() {
            if index.is_none_or(|index| index == i)
                && item.selectable()
                && item.selected != selected
            {
                self.approved = None;
                item.selected = selected;
            }
        }
    }

    pub fn approve(&mut self, operation_id: String, sid: String, now: u64) {
        self.approved = None;
        let mut targets: Vec<_> = self
            .registry
            .iter()
            .chain(&self.files)
            .filter(|item| item.selected)
            .filter_map(|item| item.target.clone())
            .collect();
        if targets.is_empty() || sid.is_empty() || operation_id.is_empty() {
            return;
        }
        // Keep the product registration available until file ownership checks finish.
        // An uninstalled program has none, and its keys go after their subkeys.
        targets.sort_by_key(|target| match target {
            CleanupTarget::ReviewedLeftover {
                source: ReviewedSource::File { .. },
                ..
            } => (false, Reverse(0)),
            CleanupTarget::ReviewedLeftover {
                source: ReviewedSource::RegistryKey { path, .. },
                uninstalled_root: Some(_),
                ..
            } => (true, Reverse(path.matches('\\').count())),
            _ => (true, Reverse(0)),
        });
        let plan = OperationPlan {
            id: operation_id,
            module: Module::DesktopUninstall,
            account_scope: self.options.scope.clone(),
            scan_intensity: Some(self.options.intensity.clone()),
            targets,
            requested_by_sid: sid.clone(),
            created_epoch_seconds: now,
        };
        let approval = Approval {
            operation_id: plan.id.clone(),
            plan_fingerprint: plan.fingerprint(),
            account_scope: plan.account_scope.clone(),
            granted_by_sid: sid,
            expires_epoch_seconds: now.saturating_add(900),
        };
        self.approved = Some((plan, approval));
    }

    pub fn approved(&self, now: u64) -> Option<(&OperationPlan, &Approval)> {
        let (plan, approval) = self.approved.as_ref()?;
        approval.validate(plan, &plan.requested_by_sid, now).ok()?;
        Some((plan, approval))
    }
}

fn split_path(path: &str) -> (String, String) {
    let (parent, name) = path.rsplit_once('\\').unwrap_or(("", path));
    (parent.to_owned(), name.to_owned())
}
