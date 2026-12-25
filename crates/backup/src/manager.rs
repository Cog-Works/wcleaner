use serde::{Deserialize, Serialize};
use std::collections::{BTreeMap, BTreeSet};
use std::path::{Path, PathBuf};
use thiserror::Error;
use wcleaner_core::{CleanupTarget, OperationPlan};
use wcleaner_storage::{
    OperationHistoryRecord, OperationJournalEntryRecord, ReadOnlyStore, StorageError, Store,
};

use crate::registry::{
    RegistryBackupCatalog, RegistryBackupError, RegistryBackupIo, RegistryBackupManifest,
    RegistryHiveBackupCatalog, RegistryHiveBackupManifest, RegistryKeySnapshot,
    list_registry_backups, list_registry_backups_unverified, list_registry_hive_backups,
    list_registry_hive_backups_unverified, purge_registry_backup, purge_registry_hive_backup,
    read_registry_backup, read_registry_backup_snapshot, restore_registry_backup,
};
use crate::{
    BackupCatalog, BackupError, BackupManifest, FileCopyBackup, SecurityMetadataIo, hash_file,
    is_reparse_point, list_file_backups, list_file_backups_unverified, list_file_copy_backups,
    list_file_copy_backups_unverified, purge_file_backup, purge_file_copy_backup,
    restore_backup_selective_with_security,
};

const ROLLBACK_EVIDENCE_KIND: &str = "backup-rollback";
const ROLLBACK_EVIDENCE_VERSION: u32 = 1;

#[derive(Debug, Error)]
pub enum BackupManagerError {
    #[error(transparent)]
    Storage(#[from] StorageError),
    #[error(transparent)]
    Backup(#[from] BackupError),
    #[error(transparent)]
    Registry(#[from] RegistryBackupError),
    #[error(transparent)]
    Json(#[from] serde_json::Error),
    #[error("operation is missing: {0}")]
    MissingOperation(String),
    #[error("rollback backup selection is unknown for operation {operation_id}: {backup_id}")]
    UnknownBackupSelection {
        operation_id: String,
        backup_id: String,
    },
    #[error("rollback journal evidence is invalid: {0}")]
    InvalidRollbackJournal(String),
    #[error("backup id is ambiguous across backup catalogs: {0}")]
    DuplicateBackupId(String),
}

#[derive(Clone, Copy, Debug, Eq, PartialEq, Ord, PartialOrd, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum RollbackBackupKind {
    File,
    Registry,
}

#[derive(Clone, Copy, Debug, Eq, PartialEq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum RollbackJournalState {
    Unattempted,
    InProgress,
    Conflicted,
    Failed,
    Completed,
}

#[derive(Clone, Copy, Debug, Eq, PartialEq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum RollbackAssessmentStatus {
    Pending,
    AlreadyRestored,
    Conflicted,
    Unavailable,
}

#[derive(Clone, Debug, Eq, PartialEq, Serialize)]
pub struct OperationRollbackBackup {
    pub backup_id: String,
    pub kind: RollbackBackupKind,
    pub operation_id: String,
    pub item_key: Option<String>,
    pub source: String,
    pub created_epoch_seconds: u64,
    pub entry_count: usize,
    pub size_bytes: Option<u64>,
    pub selected: bool,
    pub journal_state: RollbackJournalState,
    pub assessment: RollbackAssessmentStatus,
    pub conflicts: Vec<String>,
    pub detail: Option<String>,
}

#[derive(Clone, Debug, Eq, PartialEq, Serialize)]
pub struct NonReversibleChange {
    pub target_type: String,
    pub identity: String,
    pub recovery_limit: String,
    pub vendor_reinstall_required: bool,
}

#[derive(Clone, Debug, Eq, PartialEq, Serialize)]
pub struct OperationRollbackPreview {
    pub operation_id: String,
    pub module: String,
    pub account_scope: String,
    pub operation_state: String,
    pub backups: Vec<OperationRollbackBackup>,
    pub selected_backup_ids: Vec<String>,
    pub pending_backup_ids: Vec<String>,
    pub already_restored_backup_ids: Vec<String>,
    pub conflicted_backup_ids: Vec<String>,
    pub unavailable_backup_ids: Vec<String>,
    pub missing_backup_ids: Vec<String>,
    pub registry_hive_backup_ids_excluded: Vec<String>,
    pub file_copy_backup_ids_excluded: Vec<String>,
    pub corrupt_file_backup_ids: Vec<String>,
    pub corrupt_registry_backup_ids: Vec<String>,
    pub corrupt_registry_hive_backup_ids: Vec<String>,
    pub corrupt_file_copy_backup_ids: Vec<String>,
    pub vendor_changes: Vec<NonReversibleChange>,
    pub other_non_reversible_changes: Vec<NonReversibleChange>,
    pub recycle_bin_receipts: Vec<serde_json::Value>,
    pub vendor_changes_reversible: bool,
    pub vendor_reinstall_limit: String,
    pub hive_recovery_limit: String,
    pub active_recovery_warning: Option<String>,
    pub read_only: bool,
}

#[derive(Clone, Debug, Eq, PartialEq, Serialize)]
pub struct RollbackConflict {
    pub backup_id: String,
    pub kind: RollbackBackupKind,
    pub conflicts: Vec<String>,
}

#[derive(Clone, Debug, Eq, PartialEq, Serialize)]
pub struct RollbackItemError {
    pub backup_id: String,
    pub kind: RollbackBackupKind,
    pub error: String,
}

#[derive(Clone, Debug, Eq, PartialEq, Serialize)]
pub struct OperationRollbackReport {
    pub operation_id: String,
    pub operation_state: String,
    pub requested_backup_ids: Vec<String>,
    pub restored_backup_ids: Vec<String>,
    pub already_restored_backup_ids: Vec<String>,
    pub conflicted: Vec<RollbackConflict>,
    pub skipped_unavailable_backup_ids: Vec<String>,
    pub errors: Vec<RollbackItemError>,
    pub remaining_backup_ids: Vec<String>,
    pub missing_backup_ids: Vec<String>,
    pub rollback_complete: bool,
    pub journal_evidence_written: usize,
    pub vendor_changes_reversible: bool,
    pub vendor_reinstall_limit: String,
    pub vendor_changes: Vec<NonReversibleChange>,
    pub other_non_reversible_changes: Vec<NonReversibleChange>,
}

#[derive(Clone, Copy, Debug, Eq, PartialEq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
enum RollbackEvent {
    Started,
    Completed,
    Conflicted,
    Failed,
}

#[derive(Clone, Debug, Eq, PartialEq, Serialize, Deserialize)]
struct RollbackEvidence {
    format_version: u32,
    event: RollbackEvent,
    operation_id: String,
    backup_id: String,
    backup_kind: RollbackBackupKind,
    detail: Option<String>,
    created_epoch_seconds: u64,
}

struct OperationData {
    record: OperationHistoryRecord,
    plan: Option<OperationPlan>,
    journal: Vec<OperationJournalEntryRecord>,
}

fn read_operation_data_readonly(
    store: &ReadOnlyStore,
    operation_id: &str,
) -> Result<Option<OperationData>, BackupManagerError> {
    let Some(record) = store.operation_history_record(operation_id)? else {
        return Ok(None);
    };
    Ok(Some(OperationData {
        plan: store.operation_plan(operation_id)?,
        journal: store.operation_journal_entries(operation_id)?,
        record,
    }))
}

fn read_operation_data_store(
    store: &Store,
    operation_id: &str,
) -> Result<Option<OperationData>, BackupManagerError> {
    let Some(record) = store.operation_history_record(operation_id)? else {
        return Ok(None);
    };
    Ok(Some(OperationData {
        plan: store.operation_plan(operation_id)?,
        journal: store.operation_journal_entries(operation_id)?,
        record,
    }))
}

pub fn collect_backup_id_strings(value: &serde_json::Value, ids: &mut BTreeSet<String>) {
    match value {
        serde_json::Value::Object(map) => {
            for (key, child) in map {
                if key.contains("backup_id") {
                    if let Some(id) = child.as_str() {
                        ids.insert(id.to_string());
                    } else if let Some(children) = child.as_array() {
                        ids.extend(
                            children
                                .iter()
                                .filter_map(serde_json::Value::as_str)
                                .map(str::to_string),
                        );
                    }
                }
                collect_backup_id_strings(child, ids);
            }
        }
        serde_json::Value::Array(children) => {
            for child in children {
                collect_backup_id_strings(child, ids);
            }
        }
        _ => {}
    }
}

pub fn active_recovery_backup_ids(
    store: &ReadOnlyStore,
) -> Result<BTreeSet<String>, BackupManagerError> {
    let mut ids = BTreeSet::new();
    for (operation_id, _) in store.unfinished_operations()? {
        if let Some(record) = store.operation_history_record(&operation_id)? {
            for item in record.items {
                let payload = serde_json::from_str::<serde_json::Value>(&item.payload_json)
                    .map_err(|error| {
                        BackupManagerError::InvalidRollbackJournal(format!(
                            "operation {operation_id} item payload is not valid JSON: {error}"
                        ))
                    })?;
                collect_backup_id_strings(&payload, &mut ids);
            }
        }
        if let Some(plan) = store.operation_plan(&operation_id)? {
            collect_backup_id_strings(&serde_json::to_value(plan)?, &mut ids);
        }
        for entry in store.operation_journal_entries(&operation_id)? {
            let payload = serde_json::from_str::<serde_json::Value>(&entry.payload_json).map_err(
                |error| {
                    BackupManagerError::InvalidRollbackJournal(format!(
                        "operation {operation_id} journal payload is not valid JSON: {error}"
                    ))
                },
            )?;
            collect_backup_id_strings(&payload, &mut ids);
        }
    }
    let rollback_transition = format!("evidence:{ROLLBACK_EVIDENCE_KIND}");
    for operation_id in store.operation_ids_with_journal_transition(&rollback_transition)? {
        let states = rollback_states(
            &store.operation_journal_entries(&operation_id)?,
            &operation_id,
        )?;
        ids.extend(
            states
                .into_iter()
                .filter(|(_, state)| {
                    matches!(
                        state,
                        RollbackJournalState::InProgress
                            | RollbackJournalState::Conflicted
                            | RollbackJournalState::Failed
                    )
                })
                .map(|(backup_id, _)| backup_id),
        );
    }
    Ok(ids)
}

#[derive(Clone, Debug, Eq, PartialEq, Serialize)]
pub struct BackupRetentionPurgeReport {
    pub cutoff_epoch_seconds: u64,
    pub purged_files: Vec<String>,
    pub purged_file_copies: Vec<String>,
    pub purged_registry: Vec<String>,
    pub purged_registry_hives: Vec<String>,
    pub active_file_backup_ids_retained: Vec<String>,
    pub active_file_copy_backup_ids_retained: Vec<String>,
    pub active_registry_backup_ids_retained: Vec<String>,
    pub active_registry_hive_backup_ids_retained: Vec<String>,
    pub corrupt_file_backup_ids_retained: Vec<String>,
    pub corrupt_file_copy_backup_ids_retained: Vec<String>,
    pub corrupt_registry_backup_ids_retained: Vec<String>,
    pub corrupt_registry_hive_backup_ids_retained: Vec<String>,
}

pub fn purge_backups_older_than(
    vault: &Path,
    days: u64,
    now_epoch_seconds: u64,
    active_backup_ids: &BTreeSet<String>,
) -> Result<BackupRetentionPurgeReport, BackupManagerError> {
    let cutoff = now_epoch_seconds.saturating_sub(days.saturating_mul(86_400));
    let files = list_file_backups(vault)?;
    let (file_copies, corrupt_file_copy_backup_ids) = list_file_copy_backups(vault)?;
    let registry = list_registry_backups(vault)?;
    let hives = list_registry_hive_backups(vault)?;
    let mut protected_files = Vec::new();
    let mut protected_registry = Vec::new();
    let mut protected_hives = Vec::new();
    let mut purged_files = Vec::new();
    for backup in files
        .backups
        .iter()
        .filter(|backup| backup.created_epoch_seconds < cutoff)
    {
        if active_backup_ids.contains(&backup.backup_id) {
            protected_files.push(backup.backup_id.clone());
        } else if purge_file_backup(vault, &backup.backup_id)? {
            purged_files.push(backup.backup_id.clone());
        }
    }
    let mut protected_file_copies = Vec::new();
    let mut purged_file_copies = Vec::new();
    for backup in file_copies
        .iter()
        .filter(|backup| backup.created_epoch_seconds < cutoff)
    {
        if active_backup_ids.contains(&backup.backup_id) {
            protected_file_copies.push(backup.backup_id.clone());
        } else if purge_file_copy_backup(vault, &backup.backup_id)? {
            purged_file_copies.push(backup.backup_id.clone());
        }
    }
    let mut purged_registry = Vec::new();
    for backup in registry
        .backups
        .iter()
        .filter(|backup| backup.created_epoch_seconds < cutoff)
    {
        if active_backup_ids.contains(&backup.backup_id) {
            protected_registry.push(backup.backup_id.clone());
        } else if purge_registry_backup(vault, &backup.backup_id)? {
            purged_registry.push(backup.backup_id.clone());
        }
    }
    let mut purged_hives = Vec::new();
    for backup in hives
        .backups
        .iter()
        .filter(|backup| backup.created_epoch_seconds < cutoff)
    {
        if active_backup_ids.contains(&backup.backup_id) {
            protected_hives.push(backup.backup_id.clone());
        } else if purge_registry_hive_backup(vault, &backup.backup_id)? {
            purged_hives.push(backup.backup_id.clone());
        }
    }
    protected_files.sort();
    protected_file_copies.sort();
    protected_registry.sort();
    protected_hives.sort();
    Ok(BackupRetentionPurgeReport {
        cutoff_epoch_seconds: cutoff,
        purged_files,
        purged_file_copies,
        purged_registry,
        purged_registry_hives: purged_hives,
        active_file_backup_ids_retained: protected_files,
        active_file_copy_backup_ids_retained: protected_file_copies,
        active_registry_backup_ids_retained: protected_registry,
        active_registry_hive_backup_ids_retained: protected_hives,
        corrupt_file_backup_ids_retained: files.corrupt_backup_ids,
        corrupt_file_copy_backup_ids_retained: corrupt_file_copy_backup_ids,
        corrupt_registry_backup_ids_retained: registry.corrupt_backup_ids,
        corrupt_registry_hive_backup_ids_retained: hives.corrupt_backup_ids,
    })
}

fn rollback_states(
    journal: &[OperationJournalEntryRecord],
    operation_id: &str,
) -> Result<BTreeMap<String, RollbackJournalState>, BackupManagerError> {
    let transition = format!("evidence:{ROLLBACK_EVIDENCE_KIND}");
    let mut states = BTreeMap::new();
    for entry in journal
        .iter()
        .filter(|entry| entry.transition == transition)
    {
        let evidence: RollbackEvidence =
            serde_json::from_str(&entry.payload_json).map_err(|error| {
                BackupManagerError::InvalidRollbackJournal(format!(
                    "rollback evidence for operation {operation_id} is not valid JSON: {error}"
                ))
            })?;
        if evidence.format_version != ROLLBACK_EVIDENCE_VERSION {
            return Err(BackupManagerError::InvalidRollbackJournal(format!(
                "unsupported rollback evidence version {}",
                evidence.format_version
            )));
        }
        if evidence.operation_id != operation_id {
            return Err(BackupManagerError::InvalidRollbackJournal(format!(
                "evidence operation {} does not match {operation_id}",
                evidence.operation_id
            )));
        }
        if evidence.backup_id.trim().is_empty() {
            return Err(BackupManagerError::InvalidRollbackJournal(format!(
                "rollback evidence for operation {operation_id} has an empty backup id"
            )));
        }
        let state = match evidence.event {
            RollbackEvent::Started => RollbackJournalState::InProgress,
            RollbackEvent::Completed => RollbackJournalState::Completed,
            RollbackEvent::Conflicted => RollbackJournalState::Conflicted,
            RollbackEvent::Failed => RollbackJournalState::Failed,
        };
        states.insert(evidence.backup_id, state);
    }
    Ok(states)
}

struct FileAssessment {
    status: RollbackAssessmentStatus,
    conflicts: Vec<String>,
    missing_relative_paths: Vec<String>,
    root_only_restore: bool,
    detail: Option<String>,
}

fn unavailable_file_assessment(detail: String) -> FileAssessment {
    FileAssessment {
        status: RollbackAssessmentStatus::Unavailable,
        conflicts: Vec::new(),
        missing_relative_paths: Vec::new(),
        root_only_restore: false,
        detail: Some(detail),
    }
}

fn file_entry_target(
    manifest: &crate::BackupManifest,
    destination: &Path,
    relative_path: &str,
) -> PathBuf {
    if manifest.original_is_directory {
        destination.join(Path::new(relative_path))
    } else {
        destination.to_path_buf()
    }
}

fn assess_file_backup(vault: &Path, backup_id: &str) -> Result<FileAssessment, BackupManagerError> {
    // Assessment only inspects destination conflicts. Mutation paths
    // (restore_backup_selective_with_security) hash-verify every selected
    // entry before touching the destination.
    let manifest = BackupManifest::load(vault, backup_id)?;
    assess_file_backup_manifest(&manifest)
}

fn assess_file_backup_manifest(
    manifest: &BackupManifest,
) -> Result<FileAssessment, BackupManagerError> {
    let destination = PathBuf::from(&manifest.original_path);
    let mut conflicts = Vec::new();
    let mut missing_relative_paths = Vec::new();
    let mut root_only_restore = false;

    if manifest.original_is_directory {
        match std::fs::symlink_metadata(&destination) {
            Ok(metadata) if metadata.is_dir() && !is_reparse_point(&metadata) => {}
            Ok(_) => conflicts.push(destination.display().to_string()),
            Err(error) if error.kind() == std::io::ErrorKind::NotFound => {
                root_only_restore = manifest.entries.is_empty();
            }
            Err(error) => {
                return Ok(unavailable_file_assessment(format!(
                    "current destination state is unavailable: {error}"
                )));
            }
        }
    }

    for entry in &manifest.entries {
        let target = file_entry_target(manifest, &destination, &entry.relative_path);
        match std::fs::symlink_metadata(&target) {
            Ok(metadata) => {
                if entry.is_directory {
                    if !(metadata.is_dir() && !is_reparse_point(&metadata)) {
                        conflicts.push(target.display().to_string());
                    }
                } else if metadata.is_file()
                    && !is_reparse_point(&metadata)
                    && metadata.len() == entry.size_bytes
                {
                    match hash_file(&target) {
                        Ok(hash) if entry.sha256.as_deref() == Some(hash.as_str()) => {}
                        Ok(_) => conflicts.push(target.display().to_string()),
                        Err(error) => {
                            return Ok(unavailable_file_assessment(format!(
                                "current file cannot be compared safely: {error}"
                            )));
                        }
                    }
                } else {
                    conflicts.push(target.display().to_string());
                }
            }
            Err(error) if error.kind() == std::io::ErrorKind::NotFound => {
                missing_relative_paths.push(entry.relative_path.clone());
            }
            Err(error) => {
                return Ok(unavailable_file_assessment(format!(
                    "current destination entry state is unavailable: {error}"
                )));
            }
        }
    }
    conflicts.sort();
    conflicts.dedup();
    let status = if !conflicts.is_empty() {
        RollbackAssessmentStatus::Conflicted
    } else if missing_relative_paths.is_empty() && !root_only_restore {
        RollbackAssessmentStatus::AlreadyRestored
    } else {
        RollbackAssessmentStatus::Pending
    };
    Ok(FileAssessment {
        status,
        conflicts,
        missing_relative_paths,
        root_only_restore,
        detail: None,
    })
}

struct RegistryAssessment {
    status: RollbackAssessmentStatus,
    conflicts: Vec<String>,
    missing_value_names: Vec<String>,
    detail: Option<String>,
}

fn registry_key_is_current_user_hive(key_path: &str) -> bool {
    let normalized = key_path.trim().to_ascii_uppercase();
    normalized == "HKCU"
        || normalized.starts_with(r"HKCU\")
        || normalized == "HKEY_CURRENT_USER"
        || normalized.starts_with(r"HKEY_CURRENT_USER\")
}

fn registry_account_unavailable_reason(
    manifest: &RegistryBackupManifest,
    io: &dyn RegistryBackupIo,
) -> Option<String> {
    if !registry_key_is_current_user_hive(&manifest.key_path) {
        return None;
    }
    let expected = manifest
        .account
        .as_deref()
        .filter(|account| !account.trim().is_empty());
    let current = io.account_identity();
    match (expected, current.as_deref()) {
        (Some(expected), Some(current)) if expected.eq_ignore_ascii_case(current) => None,
        (Some(expected), Some(current)) => Some(format!(
            "registry backup belongs to account {expected}, not current account {current}"
        )),
        (Some(expected), None) => Some(format!(
            "registry backup belongs to account {expected}, but the current account identity is unavailable"
        )),
        (None, _) => {
            Some("current-user registry backup has no account binding; rollback refused".into())
        }
    }
}

fn unavailable_registry_assessment(detail: String) -> RegistryAssessment {
    RegistryAssessment {
        status: RollbackAssessmentStatus::Unavailable,
        conflicts: Vec::new(),
        missing_value_names: Vec::new(),
        detail: Some(detail),
    }
}

fn find_value<'a>(
    snapshot: &'a RegistryKeySnapshot,
    name: &str,
) -> Option<&'a crate::registry::RegistryValueSnapshot> {
    snapshot
        .values
        .iter()
        .find(|value| value.name.eq_ignore_ascii_case(name))
}

fn assess_registry_backup(
    io: &dyn RegistryBackupIo,
    vault: &Path,
    backup_id: &str,
) -> Result<RegistryAssessment, BackupManagerError> {
    let (manifest, snapshot) = read_registry_backup(vault, backup_id)?;
    assess_registry_snapshot(io, &manifest, snapshot)
}

fn assess_registry_backup_with_manifest(
    io: &dyn RegistryBackupIo,
    vault: &Path,
    manifest: &RegistryBackupManifest,
) -> Result<RegistryAssessment, BackupManagerError> {
    let snapshot = read_registry_backup_snapshot(vault, manifest)?;
    assess_registry_snapshot(io, manifest, snapshot)
}

fn assess_registry_snapshot(
    io: &dyn RegistryBackupIo,
    manifest: &RegistryBackupManifest,
    snapshot: RegistryKeySnapshot,
) -> Result<RegistryAssessment, BackupManagerError> {
    if manifest.machine_fingerprint != io.machine_fingerprint() {
        return Ok(unavailable_registry_assessment(
            "registry backup belongs to a different machine".into(),
        ));
    }
    if let Some(reason) = registry_account_unavailable_reason(manifest, io) {
        return Ok(unavailable_registry_assessment(reason));
    }
    let exists = match io.key_exists(&manifest.view, &manifest.key_path) {
        Ok(exists) => exists,
        Err(error) => {
            return Ok(unavailable_registry_assessment(format!(
                "current registry key state is unavailable: {error}"
            )));
        }
    };
    let current = if exists {
        match io.snapshot_key(&manifest.view, &manifest.key_path) {
            Ok(snapshot) => Some(snapshot),
            Err(error) => {
                return Ok(unavailable_registry_assessment(format!(
                    "current registry key cannot be compared safely: {error}"
                )));
            }
        }
    } else {
        None
    };

    if manifest.selected_value_names.is_empty() {
        if !exists {
            return Ok(RegistryAssessment {
                status: RollbackAssessmentStatus::Pending,
                conflicts: Vec::new(),
                missing_value_names: Vec::new(),
                detail: None,
            });
        }
        if current.as_ref() == Some(&snapshot) {
            return Ok(RegistryAssessment {
                status: RollbackAssessmentStatus::AlreadyRestored,
                conflicts: Vec::new(),
                missing_value_names: Vec::new(),
                detail: None,
            });
        }
        // The backup of a leftover key has no subkeys, because those were
        // removed and backed up before it. They may be back already.
        if snapshot.subkeys.is_empty()
            && let Some(current) = current.as_ref().filter(|key| !key.subkeys.is_empty())
            && (current.values.is_empty() || current.values == snapshot.values)
        {
            return Ok(RegistryAssessment {
                status: if current.values == snapshot.values {
                    RollbackAssessmentStatus::AlreadyRestored
                } else {
                    RollbackAssessmentStatus::Pending
                },
                conflicts: Vec::new(),
                missing_value_names: Vec::new(),
                detail: None,
            });
        }
        return Ok(RegistryAssessment {
            status: RollbackAssessmentStatus::Conflicted,
            conflicts: vec![manifest.key_path.clone()],
            missing_value_names: Vec::new(),
            detail: Some(
                "current registry key differs from the verified backup; it will not be overwritten"
                    .into(),
            ),
        });
    }

    let mut conflicts = Vec::new();
    let mut missing_value_names = Vec::new();
    for name in &manifest.selected_value_names {
        let backed_up = find_value(&snapshot, name);
        let current_value = current.as_ref().and_then(|key| find_value(key, name));
        match (backed_up, current_value) {
            (Some(backed_up), Some(current_value)) if backed_up.data == current_value.data => {}
            (Some(_), Some(_)) => conflicts.push(format!("{}::{}", manifest.key_path, name)),
            (Some(_), None) => missing_value_names.push(name.clone()),
            (None, Some(_)) => conflicts.push(format!("{}::{}", manifest.key_path, name)),
            (None, None) => {}
        }
    }
    conflicts.sort();
    conflicts.dedup();
    let status = if !conflicts.is_empty() {
        RollbackAssessmentStatus::Conflicted
    } else if !missing_value_names.is_empty() {
        RollbackAssessmentStatus::Pending
    } else {
        RollbackAssessmentStatus::AlreadyRestored
    };
    Ok(RegistryAssessment {
        status,
        conflicts,
        missing_value_names,
        detail: None,
    })
}

fn collect_recycle_bin_receipts(value: &serde_json::Value, receipts: &mut Vec<serde_json::Value>) {
    match value {
        serde_json::Value::Object(map) => {
            if map.get("disposition").and_then(serde_json::Value::as_str) == Some("recycle_bin")
                && let Some(receipt) = map.get("receipt")
            {
                receipts.push(receipt.clone());
            }
            for child in map.values() {
                collect_recycle_bin_receipts(child, receipts);
            }
        }
        serde_json::Value::Array(children) => {
            for child in children {
                collect_recycle_bin_receipts(child, receipts);
            }
        }
        _ => {}
    }
}

fn operation_targets(data: &OperationData) -> Vec<CleanupTarget> {
    if let Some(plan) = &data.plan {
        return plan.targets.clone();
    }
    data.record
        .items
        .iter()
        .filter_map(|item| serde_json::from_str::<CleanupTarget>(&item.target_json).ok())
        .collect()
}

fn non_reversible_change(target: &CleanupTarget) -> Option<(bool, NonReversibleChange)> {
    let (vendor, target_type, identity, limit) = match target {
        CleanupTarget::InstallEntry { stable_id, .. } => (
            true,
            "vendor_uninstall",
            stable_id.clone(),
            "Leftover rollback cannot reinstall the program or undo the vendor uninstaller; reinstall the exact vendor package separately. Files or registry data recreated by that reinstall are rollback conflicts and are never overwritten.",
        ),
        CleanupTarget::StoreAppPackage {
            package_full_name, ..
        } => (
            true,
            "store_app_package_removal",
            package_full_name.clone(),
            "Leftover rollback cannot reinstall or reverse a Microsoft Store/package removal; use Windows package recovery or reinstall separately.",
        ),
        CleanupTarget::StoreAppPackageReset {
            package_full_name, ..
        } => (
            true,
            "store_app_package_reset",
            package_full_name.clone(),
            "Leftover rollback cannot undo a Windows app package reset or restore package-internal state.",
        ),
        CleanupTarget::SecureErasure { path, .. } => (
            false,
            "secure_erasure",
            path.clone(),
            "Secure erasure is intentionally irreversible and is never represented as a recoverable leftover backup.",
        ),
        CleanupTarget::JunkFile { path, .. } => (
            false,
            "junk_file_deletion",
            path.clone(),
            "Junk files are deleted for good and have no backup.",
        ),
        CleanupTarget::ProcessTermination {
            process_id,
            executable_path,
            ..
        } => (
            false,
            "process_termination",
            format!("{executable_path} (pid {process_id})"),
            "A terminated process cannot be unterminated; restart the application separately if needed.",
        ),
        _ => return None,
    };
    Some((
        vendor,
        NonReversibleChange {
            target_type: target_type.into(),
            identity,
            recovery_limit: limit.into(),
            vendor_reinstall_required: vendor,
        },
    ))
}

fn item_keys_by_backup_id(data: &OperationData) -> BTreeMap<String, String> {
    let mut keys = BTreeMap::new();
    for item in &data.record.items {
        if let Ok(payload) = serde_json::from_str::<serde_json::Value>(&item.payload_json) {
            let mut ids = BTreeSet::new();
            collect_backup_id_strings(&payload, &mut ids);
            for backup_id in ids {
                keys.entry(backup_id)
                    .or_insert_with(|| item.item_key.clone());
            }
        }
    }
    keys
}

fn referenced_backup_ids(data: &OperationData) -> BTreeSet<String> {
    let mut ids = BTreeSet::new();
    for item in &data.record.items {
        if let Ok(payload) = serde_json::from_str::<serde_json::Value>(&item.payload_json) {
            collect_backup_id_strings(&payload, &mut ids);
        }
    }
    if let Some(plan) = &data.plan
        && let Ok(plan) = serde_json::to_value(plan)
    {
        collect_backup_id_strings(&plan, &mut ids);
    }
    for entry in &data.journal {
        if let Ok(payload) = serde_json::from_str::<serde_json::Value>(&entry.payload_json) {
            collect_backup_id_strings(&payload, &mut ids);
        }
    }
    ids
}

fn backup_kind_rank(kind: RollbackBackupKind) -> u8 {
    match kind {
        RollbackBackupKind::Registry => 0,
        RollbackBackupKind::File => 1,
    }
}

struct RollbackCatalogs {
    file: BackupCatalog,
    registry: RegistryBackupCatalog,
    hive: RegistryHiveBackupCatalog,
    file_copy: Vec<FileCopyBackup>,
    corrupt_file_copy_backup_ids: Vec<String>,
}

fn load_rollback_catalogs(vault: &Path) -> Result<RollbackCatalogs, BackupManagerError> {
    let (file_copy, corrupt_file_copy_backup_ids) = list_file_copy_backups_unverified(vault)?;
    Ok(RollbackCatalogs {
        file: list_file_backups_unverified(vault)?,
        registry: list_registry_backups_unverified(vault)?,
        hive: list_registry_hive_backups_unverified(vault)?,
        file_copy,
        corrupt_file_copy_backup_ids,
    })
}

fn build_preview(
    data: OperationData,
    vault: &Path,
    selected_backup_ids: Option<&[String]>,
    registry_io: &dyn RegistryBackupIo,
) -> Result<OperationRollbackPreview, BackupManagerError> {
    let catalogs = load_rollback_catalogs(vault)?;
    build_preview_with_catalogs(data, vault, selected_backup_ids, registry_io, &catalogs)
}

fn build_preview_with_catalogs(
    data: OperationData,
    vault: &Path,
    selected_backup_ids: Option<&[String]>,
    registry_io: &dyn RegistryBackupIo,
    catalogs: &RollbackCatalogs,
) -> Result<OperationRollbackPreview, BackupManagerError> {
    let operation_id = data.record.operation_id.clone();
    let journal_states = rollback_states(&data.journal, &operation_id)?;
    let file_catalog = &catalogs.file;
    let registry_catalog = &catalogs.registry;
    let hive_catalog = &catalogs.hive;
    let file_copy_catalog = &catalogs.file_copy;
    let corrupt_file_copy_backup_ids = catalogs.corrupt_file_copy_backup_ids.clone();
    let file_backups = file_catalog
        .backups
        .iter()
        .filter(|manifest| manifest.operation_id == operation_id)
        .cloned()
        .collect::<Vec<_>>();
    let registry_backups = registry_catalog
        .backups
        .iter()
        .filter(|manifest| manifest.operation_id == operation_id)
        .cloned()
        .collect::<Vec<_>>();
    let hive_ids = hive_catalog
        .backups
        .iter()
        .filter(|manifest| manifest.operation_id == operation_id)
        .map(|manifest| manifest.backup_id.clone())
        .collect::<Vec<_>>();

    let mut catalog_kinds = BTreeMap::new();
    for backup_id in file_backups
        .iter()
        .map(|manifest| (manifest.backup_id.clone(), RollbackBackupKind::File))
        .chain(
            registry_backups
                .iter()
                .map(|manifest| (manifest.backup_id.clone(), RollbackBackupKind::Registry)),
        )
    {
        if catalog_kinds
            .insert(backup_id.0.clone(), backup_id.1)
            .is_some()
        {
            return Err(BackupManagerError::DuplicateBackupId(backup_id.0));
        }
    }

    let requested = selected_backup_ids.map(|ids| {
        ids.iter()
            .cloned()
            .collect::<std::collections::BTreeSet<_>>()
    });
    if let Some(requested) = &requested {
        for backup_id in requested {
            if !catalog_kinds.contains_key(backup_id) {
                return Err(BackupManagerError::UnknownBackupSelection {
                    operation_id: operation_id.clone(),
                    backup_id: backup_id.clone(),
                });
            }
        }
    }

    let item_keys = item_keys_by_backup_id(&data);
    let mut backups = Vec::new();
    for manifest in registry_backups {
        let journal_state = journal_states
            .get(&manifest.backup_id)
            .copied()
            .unwrap_or(RollbackJournalState::Unattempted);
        let selected = requested
            .as_ref()
            .is_some_and(|ids| ids.contains(&manifest.backup_id))
            || (requested.is_none() && journal_state != RollbackJournalState::Completed);
        let (assessment, conflicts, detail) = if journal_state == RollbackJournalState::Completed {
            (
                RollbackAssessmentStatus::AlreadyRestored,
                Vec::new(),
                Some("restore already completed in the Backup Manager journal".into()),
            )
        } else {
            let assessment = assess_registry_backup_with_manifest(registry_io, vault, &manifest)?;
            (assessment.status, assessment.conflicts, assessment.detail)
        };
        backups.push(OperationRollbackBackup {
            backup_id: manifest.backup_id.clone(),
            kind: RollbackBackupKind::Registry,
            operation_id: manifest.operation_id.clone(),
            item_key: item_keys.get(&manifest.backup_id).cloned(),
            source: manifest.key_path.clone(),
            created_epoch_seconds: manifest.created_epoch_seconds,
            entry_count: if manifest.selected_value_names.is_empty() {
                1
            } else {
                manifest.selected_value_names.len()
            },
            size_bytes: None,
            selected,
            journal_state,
            assessment,
            conflicts,
            detail,
        });
    }
    for manifest in file_backups {
        let journal_state = journal_states
            .get(&manifest.backup_id)
            .copied()
            .unwrap_or(RollbackJournalState::Unattempted);
        let selected = requested
            .as_ref()
            .is_some_and(|ids| ids.contains(&manifest.backup_id))
            || (requested.is_none() && journal_state != RollbackJournalState::Completed);
        let (assessment, conflicts, detail) = if journal_state == RollbackJournalState::Completed {
            (
                RollbackAssessmentStatus::AlreadyRestored,
                Vec::new(),
                Some("restore already completed in the Backup Manager journal".into()),
            )
        } else {
            let assessment = assess_file_backup_manifest(&manifest)?;
            (
                assessment.status,
                assessment.conflicts,
                assessment.detail.or_else(|| {
                    (assessment.status == RollbackAssessmentStatus::Conflicted)
                        .then(|| "existing current files differ and will not be overwritten".into())
                }),
            )
        };
        backups.push(OperationRollbackBackup {
            backup_id: manifest.backup_id.clone(),
            kind: RollbackBackupKind::File,
            operation_id: manifest.operation_id.clone(),
            item_key: Some(manifest.item_key.clone()),
            source: manifest.original_path.clone(),
            created_epoch_seconds: manifest.created_epoch_seconds,
            entry_count: manifest.entries.len(),
            size_bytes: Some(
                manifest
                    .entries
                    .iter()
                    .filter(|entry| !entry.is_directory)
                    .map(|entry| entry.size_bytes)
                    .sum(),
            ),
            selected,
            journal_state,
            assessment,
            conflicts,
            detail,
        });
    }
    backups.sort_by_key(|backup| {
        (
            backup_kind_rank(backup.kind),
            backup.created_epoch_seconds,
            // A key comes back before its subkeys.
            match backup.kind {
                RollbackBackupKind::Registry => backup.source.matches('\\').count(),
                RollbackBackupKind::File => 0,
            },
            backup.backup_id.clone(),
        )
    });

    let mut vendor_changes = Vec::new();
    let mut other_non_reversible_changes = Vec::new();
    for target in operation_targets(&data) {
        if let Some((vendor, change)) = non_reversible_change(&target) {
            if vendor {
                vendor_changes.push(change);
            } else {
                other_non_reversible_changes.push(change);
            }
        }
    }

    let mut recycle_bin_receipts = Vec::new();
    for item in &data.record.items {
        if let Ok(payload) = serde_json::from_str::<serde_json::Value>(&item.payload_json) {
            collect_recycle_bin_receipts(&payload, &mut recycle_bin_receipts);
        }
    }
    recycle_bin_receipts.sort_by_key(|receipt| receipt.to_string());
    recycle_bin_receipts.dedup();

    let referenced = referenced_backup_ids(&data);
    let copy_ids = file_copy_catalog
        .iter()
        .filter(|backup| referenced.contains(&backup.backup_id))
        .map(|backup| backup.backup_id.clone())
        .collect::<BTreeSet<_>>();
    let mut known = catalog_kinds.keys().cloned().collect::<BTreeSet<_>>();
    known.extend(hive_ids.iter().cloned());
    known.extend(copy_ids.iter().cloned());
    let missing_backup_ids = referenced.difference(&known).cloned().collect::<Vec<_>>();

    let selected_ids = backups
        .iter()
        .filter(|backup| backup.selected)
        .map(|backup| backup.backup_id.clone())
        .collect::<Vec<_>>();
    let pending = backups
        .iter()
        .filter(|backup| backup.assessment == RollbackAssessmentStatus::Pending)
        .map(|backup| backup.backup_id.clone())
        .collect::<Vec<_>>();
    let already = backups
        .iter()
        .filter(|backup| backup.assessment == RollbackAssessmentStatus::AlreadyRestored)
        .map(|backup| backup.backup_id.clone())
        .collect::<Vec<_>>();
    let conflicted = backups
        .iter()
        .filter(|backup| backup.assessment == RollbackAssessmentStatus::Conflicted)
        .map(|backup| backup.backup_id.clone())
        .collect::<Vec<_>>();
    let unavailable = backups
        .iter()
        .filter(|backup| backup.assessment == RollbackAssessmentStatus::Unavailable)
        .map(|backup| backup.backup_id.clone())
        .collect::<Vec<_>>();
    let operation_state = data.record.state.clone();
    let active_recovery_warning = matches!(
        operation_state.as_str(),
        "planned" | "awaiting_approval" | "running" | "interrupted" | "pending_restart"
    )
    .then(|| {
        "the source cleanup operation is unfinished; rollback does not cancel or resume it, and a later approved resume can remove restored leftovers again".into()
    });

    Ok(OperationRollbackPreview {
        operation_id,
        module: data.record.module,
        account_scope: data.record.account_scope,
        operation_state,
        backups,
        selected_backup_ids: selected_ids,
        pending_backup_ids: pending,
        already_restored_backup_ids: already,
        conflicted_backup_ids: conflicted,
        unavailable_backup_ids: unavailable,
        missing_backup_ids,
        registry_hive_backup_ids_excluded: hive_ids,
        file_copy_backup_ids_excluded: copy_ids.into_iter().collect(),
        corrupt_file_backup_ids: file_catalog.corrupt_backup_ids.clone(),
        corrupt_registry_backup_ids: registry_catalog.corrupt_backup_ids.clone(),
        corrupt_registry_hive_backup_ids: hive_catalog.corrupt_backup_ids.clone(),
        corrupt_file_copy_backup_ids,
        vendor_changes,
        other_non_reversible_changes,
        recycle_bin_receipts,
        vendor_changes_reversible: false,
        vendor_reinstall_limit: "Restoring leftover backups does not reinstall a program or undo vendor uninstaller/package changes. If the vendor is reinstalled first, recreated files or registry data are reported as conflicts and are not overwritten.".into(),
        hive_recovery_limit: "Full registry hive backups are disaster-recovery snapshots, not selective cleanup rollback items; verify and rehearse them separately before offline recovery.".into(),
        active_recovery_warning,
        read_only: true,
    })
}

pub fn inspect_operation_rollback(
    store: &ReadOnlyStore,
    vault: &Path,
    operation_id: &str,
    selected_backup_ids: Option<&[String]>,
    registry_io: &dyn RegistryBackupIo,
) -> Result<OperationRollbackPreview, BackupManagerError> {
    let data = read_operation_data_readonly(store, operation_id)?
        .ok_or_else(|| BackupManagerError::MissingOperation(operation_id.into()))?;
    let catalogs = load_rollback_catalogs(vault)?;
    build_preview_with_catalogs(data, vault, selected_backup_ids, registry_io, &catalogs)
}

#[derive(Clone, Debug, Serialize)]
pub struct OperationBackupDetails {
    pub file_backups: Vec<BackupManifest>,
    pub registry_backups: Vec<RegistryBackupManifest>,
    pub registry_hive_backups: Vec<RegistryHiveBackupManifest>,
    pub rollback: OperationRollbackPreview,
}

/// Read one operation's backup manifests and rollback preview from a single
/// verified vault snapshot instead of re-enumerating/re-hashing catalogs for
/// each section of an operation-details response.
pub fn inspect_operation_backup_details(
    store: &ReadOnlyStore,
    vault: &Path,
    operation_id: &str,
    selected_backup_ids: Option<&[String]>,
    registry_io: &dyn RegistryBackupIo,
) -> Result<OperationBackupDetails, BackupManagerError> {
    let data = read_operation_data_readonly(store, operation_id)?
        .ok_or_else(|| BackupManagerError::MissingOperation(operation_id.into()))?;
    let operation_id_owned = data.record.operation_id.clone();
    let catalogs = load_rollback_catalogs(vault)?;
    let rollback =
        build_preview_with_catalogs(data, vault, selected_backup_ids, registry_io, &catalogs)?;
    Ok(OperationBackupDetails {
        file_backups: catalogs
            .file
            .backups
            .into_iter()
            .filter(|manifest| manifest.operation_id == operation_id_owned)
            .collect(),
        registry_backups: catalogs
            .registry
            .backups
            .into_iter()
            .filter(|manifest| manifest.operation_id == operation_id_owned)
            .collect(),
        registry_hive_backups: catalogs
            .hive
            .backups
            .into_iter()
            .filter(|manifest| manifest.operation_id == operation_id_owned)
            .collect(),
        rollback,
    })
}

fn write_rollback_evidence(
    store: &mut Store,
    operation_id: &str,
    backup: &OperationRollbackBackup,
    event: RollbackEvent,
    detail: Option<String>,
    now_epoch_seconds: u64,
) -> Result<(), BackupManagerError> {
    let evidence = RollbackEvidence {
        format_version: ROLLBACK_EVIDENCE_VERSION,
        event,
        operation_id: operation_id.into(),
        backup_id: backup.backup_id.clone(),
        backup_kind: backup.kind,
        detail,
        created_epoch_seconds: now_epoch_seconds,
    };
    store.record_operation_evidence(
        operation_id,
        ROLLBACK_EVIDENCE_KIND,
        &serde_json::to_value(evidence)?,
        now_epoch_seconds,
    )?;
    Ok(())
}

fn restore_pending_file_backup(
    vault: &Path,
    backup_id: &str,
    security_io: Option<&dyn SecurityMetadataIo>,
) -> Result<(), BackupManagerError> {
    let assessment = assess_file_backup(vault, backup_id)?;
    match assessment.status {
        RollbackAssessmentStatus::AlreadyRestored => Ok(()),
        RollbackAssessmentStatus::Conflicted => {
            Err(BackupError::RestoreTargetExists(assessment.conflicts).into())
        }
        RollbackAssessmentStatus::Unavailable => Err(BackupError::RestoreTargetUnavailable(
            assessment
                .detail
                .unwrap_or_else(|| "current destination state is unavailable".into()),
        )
        .into()),
        RollbackAssessmentStatus::Pending => {
            if assessment.root_only_restore {
                restore_backup_selective_with_security(
                    vault,
                    backup_id,
                    None,
                    security_io,
                    None,
                    false,
                )?;
            } else {
                restore_backup_selective_with_security(
                    vault,
                    backup_id,
                    None,
                    security_io,
                    Some(&assessment.missing_relative_paths),
                    true,
                )?;
            }
            Ok(())
        }
    }
}

fn restore_pending_registry_backup(
    io: &mut dyn RegistryBackupIo,
    vault: &Path,
    backup_id: &str,
) -> Result<(), BackupManagerError> {
    let assessment = assess_registry_backup(io, vault, backup_id)?;
    match assessment.status {
        RollbackAssessmentStatus::AlreadyRestored => return Ok(()),
        RollbackAssessmentStatus::Conflicted => {
            return Err(RegistryBackupError::Target(format!(
                "current registry state conflicts and will not be overwritten: {}",
                assessment.conflicts.join("; ")
            ))
            .into());
        }
        RollbackAssessmentStatus::Unavailable => {
            return Err(RegistryBackupError::Target(
                assessment
                    .detail
                    .unwrap_or_else(|| "current registry state is unavailable".into()),
            )
            .into());
        }
        RollbackAssessmentStatus::Pending => {}
    }
    let (manifest, snapshot) = read_registry_backup(vault, backup_id)?;
    if manifest.machine_fingerprint != io.machine_fingerprint() {
        return Err(RegistryBackupError::WrongMachine.into());
    }
    if manifest.selected_value_names.is_empty() {
        restore_registry_backup(io, vault, backup_id)?;
        return Ok(());
    }
    let needed = assessment.missing_value_names;
    if needed.is_empty() {
        return Ok(());
    }
    let mut filtered = snapshot;
    filtered.values.retain(|value| {
        needed
            .iter()
            .any(|name| value.name.eq_ignore_ascii_case(name))
    });
    io.restore_selected_values(&filtered, &needed)
        .map_err(RegistryBackupError::Target)?;
    Ok(())
}

pub fn execute_operation_rollback(
    store: &mut Store,
    vault: &Path,
    operation_id: &str,
    selected_backup_ids: Option<&[String]>,
    security_io: Option<&dyn SecurityMetadataIo>,
    registry_io: &mut dyn RegistryBackupIo,
    now_epoch_seconds: u64,
) -> Result<OperationRollbackReport, BackupManagerError> {
    let _cleanup_guard = store.lock_cleanup()?;
    let data = read_operation_data_store(store, operation_id)?
        .ok_or_else(|| BackupManagerError::MissingOperation(operation_id.into()))?;
    let preview = build_preview(data, vault, selected_backup_ids, registry_io)?;
    let mut journal_evidence_written = 0usize;
    let mut restored_backup_ids = Vec::new();
    let mut already_restored_backup_ids = Vec::new();
    let mut conflicted = Vec::new();
    let mut skipped_unavailable_backup_ids = Vec::new();
    let mut errors = Vec::new();
    let mut completed_ids = preview
        .backups
        .iter()
        .filter(|backup| backup.journal_state == RollbackJournalState::Completed)
        .map(|backup| backup.backup_id.clone())
        .collect::<BTreeSet<_>>();

    for backup in preview
        .backups
        .iter()
        .filter(|backup| backup.selected)
        .cloned()
    {
        match backup.assessment {
            RollbackAssessmentStatus::AlreadyRestored => {
                if backup.journal_state != RollbackJournalState::Completed {
                    write_rollback_evidence(
                        store,
                        operation_id,
                        &backup,
                        RollbackEvent::Completed,
                        Some("exact backed-up state was already present; no payload rewrite was needed".into()),
                        now_epoch_seconds,
                    )?;
                    journal_evidence_written += 1;
                }
                completed_ids.insert(backup.backup_id.clone());
                already_restored_backup_ids.push(backup.backup_id.clone());
            }
            RollbackAssessmentStatus::Conflicted => {
                write_rollback_evidence(
                    store,
                    operation_id,
                    &backup,
                    RollbackEvent::Conflicted,
                    Some(backup.conflicts.join("; ")),
                    now_epoch_seconds,
                )?;
                journal_evidence_written += 1;
                conflicted.push(RollbackConflict {
                    backup_id: backup.backup_id.clone(),
                    kind: backup.kind,
                    conflicts: backup.conflicts.clone(),
                });
            }
            RollbackAssessmentStatus::Unavailable => {
                write_rollback_evidence(
                    store,
                    operation_id,
                    &backup,
                    RollbackEvent::Failed,
                    Some(backup.detail.clone().unwrap_or_else(|| {
                        "current state is unavailable; rollback was not attempted".into()
                    })),
                    now_epoch_seconds,
                )?;
                journal_evidence_written += 1;
                skipped_unavailable_backup_ids.push(backup.backup_id.clone());
            }
            RollbackAssessmentStatus::Pending => {
                write_rollback_evidence(
                    store,
                    operation_id,
                    &backup,
                    RollbackEvent::Started,
                    None,
                    now_epoch_seconds,
                )?;
                journal_evidence_written += 1;
                let result = match backup.kind {
                    RollbackBackupKind::File => {
                        restore_pending_file_backup(vault, &backup.backup_id, security_io)
                            .map_err(|error| error.to_string())
                    }
                    RollbackBackupKind::Registry => {
                        restore_pending_registry_backup(registry_io, vault, &backup.backup_id)
                            .map_err(|error| error.to_string())
                    }
                };
                match result {
                    Ok(()) => {
                        write_rollback_evidence(
                            store,
                            operation_id,
                            &backup,
                            RollbackEvent::Completed,
                            None,
                            now_epoch_seconds,
                        )?;
                        journal_evidence_written += 1;
                        completed_ids.insert(backup.backup_id.clone());
                        restored_backup_ids.push(backup.backup_id.clone());
                    }
                    Err(error) => {
                        write_rollback_evidence(
                            store,
                            operation_id,
                            &backup,
                            RollbackEvent::Failed,
                            Some(error.clone()),
                            now_epoch_seconds,
                        )?;
                        journal_evidence_written += 1;
                        errors.push(RollbackItemError {
                            backup_id: backup.backup_id.clone(),
                            kind: backup.kind,
                            error,
                        });
                        break;
                    }
                }
            }
        }
    }

    restored_backup_ids.sort();
    already_restored_backup_ids.sort();
    skipped_unavailable_backup_ids.sort();
    let remaining_backup_ids = preview
        .backups
        .iter()
        .filter(|backup| !completed_ids.contains(&backup.backup_id))
        .map(|backup| backup.backup_id.clone())
        .collect::<Vec<_>>();
    let rollback_complete = preview.missing_backup_ids.is_empty()
        && preview
            .backups
            .iter()
            .all(|backup| completed_ids.contains(&backup.backup_id));
    Ok(OperationRollbackReport {
        operation_id: preview.operation_id,
        operation_state: preview.operation_state,
        requested_backup_ids: preview.selected_backup_ids,
        restored_backup_ids,
        already_restored_backup_ids,
        conflicted,
        skipped_unavailable_backup_ids,
        errors,
        remaining_backup_ids,
        missing_backup_ids: preview.missing_backup_ids,
        rollback_complete,
        journal_evidence_written,
        vendor_changes_reversible: false,
        vendor_reinstall_limit: preview.vendor_reinstall_limit,
        vendor_changes: preview.vendor_changes,
        other_non_reversible_changes: preview.other_non_reversible_changes,
    })
}
