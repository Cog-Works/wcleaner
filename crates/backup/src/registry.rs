use crate::{DiskSpaceProbe, validate_backup_id};
use serde::{Deserialize, Serialize};
use sha2::{Digest, Sha256};
use std::collections::BTreeMap;
use std::fs;
use std::path::{Path, PathBuf};
use thiserror::Error;
use wcleaner_core::{RegistryView, stable_hex_digest};

const REGISTRY_BACKUP_FORMAT_VERSION: u32 = 2;

#[derive(Clone, Debug, Eq, PartialEq, Serialize, Deserialize)]
pub enum RegistryValueData {
    String(String),
    ExpandString(String),
    MultiString(Vec<String>),
    U32(u32),
    U64(u64),
    Bytes(Vec<u8>),
    Other { kind: u32, data: Vec<u8> },
}

#[derive(Clone, Debug, Eq, PartialEq, Serialize, Deserialize)]
pub struct RegistryValueSnapshot {
    pub name: String,
    pub data: RegistryValueData,
}

#[derive(Clone, Debug, Eq, PartialEq, Serialize, Deserialize)]
pub struct RegistryKeySnapshot {
    pub key_path: String,
    pub view: RegistryView,
    pub values: Vec<RegistryValueSnapshot>,
    pub subkeys: BTreeMap<String, RegistryKeySnapshot>,
}

#[derive(Clone, Debug, Eq, PartialEq, Serialize, Deserialize)]
pub struct RegistryBackupManifest {
    pub format_version: u32,
    pub backup_id: String,
    pub operation_id: String,
    pub key_path: String,
    pub view: RegistryView,
    pub machine_fingerprint: String,
    #[serde(default)]
    pub selected_value_names: Vec<String>,
    pub snapshot_sha256: String,
    pub created_epoch_seconds: u64,
}

#[derive(Debug, Error)]
pub enum RegistryBackupError {
    #[error(transparent)]
    Io(#[from] std::io::Error),
    #[error(transparent)]
    Json(#[from] serde_json::Error),
    #[error("registry backup source failed: {0}")]
    Source(String),
    #[error("registry restore target failed: {0}")]
    Target(String),
    #[error("registry backup is corrupt or incomplete")]
    CorruptBackup,
    #[error("registry backup belongs to a different machine")]
    WrongMachine,
    #[error("registry backup id is invalid")]
    InvalidBackupId,
    #[error("insufficient registry backup space: {0}")]
    InsufficientSpace(String),
    #[error("registry restore selection matched no backed-up values")]
    EmptySelection,
}

pub trait RegistryBackupIo {
    fn machine_fingerprint(&self) -> String;
    fn snapshot_key(
        &self,
        view: &RegistryView,
        key_path: &str,
    ) -> Result<RegistryKeySnapshot, String>;
    fn restore_key(&mut self, snapshot: &RegistryKeySnapshot) -> Result<(), String>;

    fn restore_selected_values(
        &mut self,
        snapshot: &RegistryKeySnapshot,
        value_names: &[String],
    ) -> Result<(), String> {
        let _ = (snapshot, value_names);
        Err("selective registry value restore is not supported by this adapter".into())
    }
}

#[derive(Clone, Copy)]
pub struct RegistryBackupContext<'a> {
    pub vault: &'a Path,
    pub operation_id: &'a str,
    pub now_epoch_seconds: u64,
    pub disk_space_probe: &'a dyn DiskSpaceProbe,
}

pub(super) fn registry_backup_id(
    operation_id: &str,
    view: &RegistryView,
    key_path: &str,
) -> String {
    stable_hex_digest(format!("registry:{operation_id}:{}:{key_path}", view_name(view)).as_bytes())
}

fn ensure_registry_backup_space(
    vault: &Path,
    snapshot_json: &str,
    manifest_json: &str,
    disk_space_probe: &dyn DiskSpaceProbe,
) -> Result<(), RegistryBackupError> {
    let required_bytes = (snapshot_json.len() as u64).saturating_add(manifest_json.len() as u64);
    disk_space_probe
        .ensure_free_space(vault, required_bytes)
        .map_err(RegistryBackupError::InsufficientSpace)
}

pub fn backup_registry_key(
    io: &dyn RegistryBackupIo,
    view: &RegistryView,
    key_path: &str,
    context: RegistryBackupContext<'_>,
) -> Result<RegistryBackupManifest, RegistryBackupError> {
    let snapshot = io
        .snapshot_key(view, key_path)
        .map_err(RegistryBackupError::Source)?;
    validate_snapshot_identity(&snapshot, view, key_path)?;
    let snapshot_json = serde_json::to_string_pretty(&snapshot)?;
    let snapshot_hash = sha256_hex(snapshot_json.as_bytes());
    let backup_id = registry_backup_id(context.operation_id, view, key_path);
    let root = registry_backup_root(context.vault, &backup_id);
    if root.exists() {
        let (existing, _) = verify_registry_backup_at(&root)?;
        if existing.operation_id != context.operation_id
            || !existing.key_path.eq_ignore_ascii_case(key_path)
            || existing.view != *view
        {
            return Err(RegistryBackupError::CorruptBackup);
        }
        return Ok(existing);
    }
    let manifest = RegistryBackupManifest {
        format_version: REGISTRY_BACKUP_FORMAT_VERSION,
        backup_id: backup_id.clone(),
        operation_id: context.operation_id.into(),
        key_path: key_path.into(),
        view: view.clone(),
        machine_fingerprint: io.machine_fingerprint(),
        selected_value_names: Vec::new(),
        snapshot_sha256: snapshot_hash,
        created_epoch_seconds: context.now_epoch_seconds,
    };
    let manifest_json = serde_json::to_string_pretty(&manifest)?;
    ensure_registry_backup_space(
        context.vault,
        &snapshot_json,
        &manifest_json,
        context.disk_space_probe,
    )?;
    let staging = context.vault.join(format!(".registry-staging-{backup_id}"));
    if staging.exists() {
        fs::remove_dir_all(&staging)?;
    }
    fs::create_dir_all(&staging)?;
    fs::write(staging.join("snapshot.json"), &snapshot_json)?;
    fs::write(staging.join("manifest.json"), manifest_json)?;
    verify_registry_backup_at(&staging)?;
    if let Some(parent) = root.parent() {
        fs::create_dir_all(parent)?;
    }
    fs::rename(&staging, &root)?;
    Ok(manifest)
}

pub fn backup_registry_values(
    io: &dyn RegistryBackupIo,
    view: &RegistryView,
    key_path: &str,
    value_names: &[String],
    context: RegistryBackupContext<'_>,
) -> Result<RegistryBackupManifest, RegistryBackupError> {
    if value_names.is_empty() {
        return Err(RegistryBackupError::Source(
            "selective registry backup requires at least one value name".into(),
        ));
    }
    let mut selected_names = value_names.to_vec();
    selected_names.sort_by_key(|name| name.to_lowercase());
    selected_names.dedup_by(|left, right| left.eq_ignore_ascii_case(right));
    let mut snapshot = io
        .snapshot_key(view, key_path)
        .map_err(RegistryBackupError::Source)?;
    validate_snapshot_identity(&snapshot, view, key_path)?;
    snapshot.values.retain(|value| {
        selected_names
            .iter()
            .any(|selected| selected.eq_ignore_ascii_case(&value.name))
    });
    snapshot.subkeys.clear();
    let snapshot_json = serde_json::to_string_pretty(&snapshot)?;
    let snapshot_hash = sha256_hex(snapshot_json.as_bytes());
    let selection_hash = stable_hex_digest(
        selected_names
            .iter()
            .map(|name| name.to_lowercase())
            .collect::<Vec<_>>()
            .join("|")
            .as_bytes(),
    );
    let backup_id = stable_hex_digest(
        format!(
            "registry-values:{}:{}:{key_path}:{selection_hash}",
            context.operation_id,
            view_name(view)
        )
        .as_bytes(),
    );
    let root = registry_backup_root(context.vault, &backup_id);
    if root.exists() {
        let (existing, _) = verify_registry_backup_at(&root)?;
        if existing.operation_id != context.operation_id
            || !existing.key_path.eq_ignore_ascii_case(key_path)
            || existing.view != *view
        {
            return Err(RegistryBackupError::CorruptBackup);
        }
        return Ok(existing);
    }
    let manifest = RegistryBackupManifest {
        format_version: REGISTRY_BACKUP_FORMAT_VERSION,
        backup_id: backup_id.clone(),
        operation_id: context.operation_id.into(),
        key_path: key_path.into(),
        view: view.clone(),
        machine_fingerprint: io.machine_fingerprint(),
        selected_value_names: selected_names,
        snapshot_sha256: snapshot_hash,
        created_epoch_seconds: context.now_epoch_seconds,
    };
    let manifest_json = serde_json::to_string_pretty(&manifest)?;
    ensure_registry_backup_space(
        context.vault,
        &snapshot_json,
        &manifest_json,
        context.disk_space_probe,
    )?;
    let staging = context.vault.join(format!(".registry-staging-{backup_id}"));
    if staging.exists() {
        fs::remove_dir_all(&staging)?;
    }
    fs::create_dir_all(&staging)?;
    fs::write(staging.join("snapshot.json"), &snapshot_json)?;
    fs::write(staging.join("manifest.json"), manifest_json)?;
    verify_registry_backup_at(&staging)?;
    if let Some(parent) = root.parent() {
        fs::create_dir_all(parent)?;
    }
    fs::rename(&staging, &root)?;
    Ok(manifest)
}

pub fn restore_registry_backup(
    io: &mut dyn RegistryBackupIo,
    vault: &Path,
    backup_id: &str,
) -> Result<RegistryKeySnapshot, RegistryBackupError> {
    crate::validate_backup_id(backup_id).map_err(|_| RegistryBackupError::InvalidBackupId)?;
    let root = registry_backup_root(vault, backup_id);
    let (manifest, snapshot) = verify_registry_backup_at(&root)?;
    if manifest.backup_id != backup_id {
        return Err(RegistryBackupError::CorruptBackup);
    }
    if manifest.machine_fingerprint != io.machine_fingerprint() {
        return Err(RegistryBackupError::WrongMachine);
    }
    validate_snapshot_identity(&snapshot, &manifest.view, &manifest.key_path)?;
    if !manifest.selected_value_names.is_empty() && manifest.format_version < 2 {
        return Err(RegistryBackupError::CorruptBackup);
    }
    if manifest.selected_value_names.is_empty() {
        io.restore_key(&snapshot)
            .map_err(RegistryBackupError::Target)?;
    } else {
        if !snapshot.subkeys.is_empty()
            || snapshot.values.iter().any(|value| {
                !manifest
                    .selected_value_names
                    .iter()
                    .any(|selected| selected.eq_ignore_ascii_case(&value.name))
            })
        {
            return Err(RegistryBackupError::CorruptBackup);
        }
        io.restore_selected_values(&snapshot, &manifest.selected_value_names)
            .map_err(RegistryBackupError::Target)?;
    }
    Ok(snapshot)
}

pub fn restore_registry_backup_selected_values(
    io: &mut dyn RegistryBackupIo,
    vault: &Path,
    backup_id: &str,
    value_names: &[String],
) -> Result<RegistryKeySnapshot, RegistryBackupError> {
    if value_names.is_empty() {
        return Err(RegistryBackupError::EmptySelection);
    }
    crate::validate_backup_id(backup_id).map_err(|_| RegistryBackupError::InvalidBackupId)?;
    let root = registry_backup_root(vault, backup_id);
    let (manifest, snapshot) = verify_registry_backup_at(&root)?;
    if manifest.backup_id != backup_id {
        return Err(RegistryBackupError::CorruptBackup);
    }
    if manifest.machine_fingerprint != io.machine_fingerprint() {
        return Err(RegistryBackupError::WrongMachine);
    }
    validate_snapshot_identity(&snapshot, &manifest.view, &manifest.key_path)?;
    let mut selected_names = value_names.to_vec();
    selected_names.sort_by_key(|name| name.to_lowercase());
    selected_names.dedup_by(|left, right| left.eq_ignore_ascii_case(right));
    if !selected_names.iter().any(|selected| {
        snapshot
            .values
            .iter()
            .any(|value| value.name.eq_ignore_ascii_case(selected))
    }) {
        return Err(RegistryBackupError::EmptySelection);
    }
    let mut filtered = snapshot.clone();
    filtered.subkeys.clear();
    filtered.values.retain(|value| {
        selected_names
            .iter()
            .any(|selected| selected.eq_ignore_ascii_case(&value.name))
    });
    io.restore_selected_values(&filtered, &selected_names)
        .map_err(RegistryBackupError::Target)?;
    Ok(filtered)
}

pub fn verify_registry_backup(
    vault: &Path,
    backup_id: &str,
) -> Result<RegistryBackupManifest, RegistryBackupError> {
    validate_backup_id(backup_id).map_err(|_| RegistryBackupError::InvalidBackupId)?;
    let (manifest, _) = verify_registry_backup_at(&registry_backup_root(vault, backup_id))?;
    if manifest.backup_id != backup_id {
        return Err(RegistryBackupError::CorruptBackup);
    }
    Ok(manifest)
}

#[derive(Clone, Debug, Eq, PartialEq, serde::Serialize)]
pub struct RegistryBackupCatalog {
    pub backups: Vec<RegistryBackupManifest>,
    pub corrupt_backup_ids: Vec<String>,
}

pub fn list_registry_backups(vault: &Path) -> Result<RegistryBackupCatalog, RegistryBackupError> {
    let root = vault.join("registry-backups");
    if !root.exists() {
        return Ok(RegistryBackupCatalog {
            backups: Vec::new(),
            corrupt_backup_ids: Vec::new(),
        });
    }
    let mut backups = Vec::new();
    let mut corrupt_backup_ids = Vec::new();
    for entry in fs::read_dir(&root)? {
        let entry = entry?;
        if !entry.file_type()?.is_dir() {
            continue;
        }
        let backup_id = entry.file_name().to_string_lossy().into_owned();
        match verify_registry_backup(vault, &backup_id) {
            Ok(manifest) => backups.push(manifest),
            Err(_) => corrupt_backup_ids.push(backup_id),
        }
    }
    backups.sort_by_key(|manifest| {
        (
            manifest.created_epoch_seconds,
            manifest.operation_id.clone(),
            manifest.backup_id.clone(),
        )
    });
    corrupt_backup_ids.sort();
    Ok(RegistryBackupCatalog {
        backups,
        corrupt_backup_ids,
    })
}

pub fn purge_registry_backup(vault: &Path, backup_id: &str) -> Result<bool, RegistryBackupError> {
    validate_backup_id(backup_id).map_err(|_| RegistryBackupError::InvalidBackupId)?;
    let root = registry_backup_root(vault, backup_id);
    if !root.exists() {
        return Ok(false);
    }
    if !root.is_dir() {
        return Err(RegistryBackupError::CorruptBackup);
    }
    fs::remove_dir_all(&root)?;
    Ok(true)
}

fn verify_registry_backup_at(
    root: &Path,
) -> Result<(RegistryBackupManifest, RegistryKeySnapshot), RegistryBackupError> {
    let manifest: RegistryBackupManifest =
        serde_json::from_str(&fs::read_to_string(root.join("manifest.json"))?)?;
    if !(1..=REGISTRY_BACKUP_FORMAT_VERSION).contains(&manifest.format_version) {
        return Err(RegistryBackupError::CorruptBackup);
    }
    let snapshot_json = fs::read_to_string(root.join("snapshot.json"))?;
    if sha256_hex(snapshot_json.as_bytes()) != manifest.snapshot_sha256 {
        return Err(RegistryBackupError::CorruptBackup);
    }
    let snapshot: RegistryKeySnapshot = serde_json::from_str(&snapshot_json)?;
    validate_snapshot_identity(&snapshot, &manifest.view, &manifest.key_path)?;
    Ok((manifest, snapshot))
}

fn validate_snapshot_identity(
    snapshot: &RegistryKeySnapshot,
    view: &RegistryView,
    key_path: &str,
) -> Result<(), RegistryBackupError> {
    if snapshot.view != *view || !snapshot.key_path.eq_ignore_ascii_case(key_path) {
        return Err(RegistryBackupError::CorruptBackup);
    }
    Ok(())
}

fn sha256_hex(bytes: &[u8]) -> String {
    let mut hasher = Sha256::new();
    hasher.update(bytes);
    hasher
        .finalize()
        .iter()
        .map(|byte| format!("{byte:02x}"))
        .collect()
}

pub(super) fn registry_backup_root(vault: &Path, backup_id: &str) -> PathBuf {
    vault.join("registry-backups").join(backup_id)
}

fn view_name(view: &RegistryView) -> &'static str {
    match view {
        RegistryView::X64 => "x64",
        RegistryView::X86 => "x86",
    }
}

#[derive(Clone, Debug, Default, Eq, PartialEq, Serialize, Deserialize)]
pub struct RegistrySnapshotDiff {
    pub added_keys: Vec<String>,
    pub removed_keys: Vec<String>,
    pub added_values: Vec<String>,
    pub removed_values: Vec<String>,
    pub changed_values: Vec<String>,
}

fn flatten_registry_snapshot(
    snapshot: &RegistryKeySnapshot,
    keys: &mut BTreeMap<String, ()>,
    values: &mut BTreeMap<String, RegistryValueData>,
) {
    keys.insert(snapshot.key_path.to_ascii_lowercase(), ());
    for value in &snapshot.values {
        values.insert(
            format!(
                "{}\\{}",
                snapshot.key_path.to_ascii_lowercase(),
                value.name.to_ascii_lowercase()
            ),
            value.data.clone(),
        );
    }
    for subkey in snapshot.subkeys.values() {
        flatten_registry_snapshot(subkey, keys, values);
    }
}

pub fn diff_registry_snapshots(
    before: &RegistryKeySnapshot,
    after: &RegistryKeySnapshot,
) -> RegistrySnapshotDiff {
    let mut before_keys = BTreeMap::new();
    let mut before_values = BTreeMap::new();
    let mut after_keys = BTreeMap::new();
    let mut after_values = BTreeMap::new();
    flatten_registry_snapshot(before, &mut before_keys, &mut before_values);
    flatten_registry_snapshot(after, &mut after_keys, &mut after_values);
    RegistrySnapshotDiff {
        added_keys: after_keys
            .keys()
            .filter(|path| !before_keys.contains_key(*path))
            .cloned()
            .collect(),
        removed_keys: before_keys
            .keys()
            .filter(|path| !after_keys.contains_key(*path))
            .cloned()
            .collect(),
        added_values: after_values
            .keys()
            .filter(|path| !before_values.contains_key(*path))
            .cloned()
            .collect(),
        removed_values: before_values
            .keys()
            .filter(|path| !after_values.contains_key(*path))
            .cloned()
            .collect(),
        changed_values: after_values
            .iter()
            .filter(|(path, value)| {
                before_values
                    .get(*path)
                    .is_some_and(|before_value| before_value != *value)
            })
            .map(|(path, _)| path.clone())
            .collect(),
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    struct AllowSpaceProbe;

    impl DiskSpaceProbe for AllowSpaceProbe {
        fn ensure_free_space(&self, _vault: &Path, _required_bytes: u64) -> Result<(), String> {
            Ok(())
        }
    }

    #[derive(Clone)]
    struct MemoryRegistry {
        fingerprint: String,
        snapshot: RegistryKeySnapshot,
        restored: Option<RegistryKeySnapshot>,
        deleted_selected_values: Vec<String>,
        fail_restore: bool,
    }

    impl RegistryBackupIo for MemoryRegistry {
        fn machine_fingerprint(&self) -> String {
            self.fingerprint.clone()
        }

        fn snapshot_key(
            &self,
            _view: &RegistryView,
            _key_path: &str,
        ) -> Result<RegistryKeySnapshot, String> {
            Ok(self.snapshot.clone())
        }

        fn restore_key(&mut self, snapshot: &RegistryKeySnapshot) -> Result<(), String> {
            if self.fail_restore {
                return Err("injected restore failure".into());
            }
            self.restored = Some(snapshot.clone());
            Ok(())
        }

        fn restore_selected_values(
            &mut self,
            snapshot: &RegistryKeySnapshot,
            value_names: &[String],
        ) -> Result<(), String> {
            if self.fail_restore {
                return Err("injected restore failure".into());
            }
            self.deleted_selected_values = value_names
                .iter()
                .filter(|name| {
                    !snapshot
                        .values
                        .iter()
                        .any(|value| value.name.eq_ignore_ascii_case(name))
                })
                .cloned()
                .collect();
            let mut restored = snapshot.clone();
            restored.values.retain(|value| {
                value_names
                    .iter()
                    .any(|selected| selected.eq_ignore_ascii_case(&value.name))
            });
            restored.subkeys.clear();
            self.restored = Some(restored);
            Ok(())
        }
    }

    fn snapshot() -> RegistryKeySnapshot {
        RegistryKeySnapshot {
            key_path: r"HKCU\Software\Fixture".into(),
            view: RegistryView::X64,
            values: vec![
                RegistryValueSnapshot {
                    name: "Binary".into(),
                    data: RegistryValueData::Bytes(vec![0, 1, 255]),
                },
                RegistryValueSnapshot {
                    name: "Expand".into(),
                    data: RegistryValueData::ExpandString("%APPDATA%\\Fixture".into()),
                },
                RegistryValueSnapshot {
                    name: "Multi".into(),
                    data: RegistryValueData::MultiString(vec!["one".into(), "unicode-ー".into()]),
                },
                RegistryValueSnapshot {
                    name: "Word".into(),
                    data: RegistryValueData::U32(32),
                },
                RegistryValueSnapshot {
                    name: "QWord".into(),
                    data: RegistryValueData::U64(64),
                },
                RegistryValueSnapshot {
                    name: "UnknownType".into(),
                    data: RegistryValueData::Other {
                        kind: 99,
                        data: vec![9, 8, 7],
                    },
                },
            ],
            subkeys: BTreeMap::from([(
                "Child".into(),
                RegistryKeySnapshot {
                    key_path: r"HKCU\Software\Fixture\Child".into(),
                    view: RegistryView::X64,
                    values: vec![RegistryValueSnapshot {
                        name: "Name".into(),
                        data: RegistryValueData::String("value".into()),
                    }],
                    subkeys: BTreeMap::new(),
                },
            )]),
        }
    }

    #[test]
    fn registry_snapshot_diff_reports_key_and_value_changes() {
        let mut before = RegistryKeySnapshot {
            key_path: r"HKCU\Software\Fixture".into(),
            view: wcleaner_core::RegistryView::X64,
            values: vec![
                RegistryValueSnapshot {
                    name: "same".into(),
                    data: RegistryValueData::String("same".into()),
                },
                RegistryValueSnapshot {
                    name: "changed".into(),
                    data: RegistryValueData::U32(1),
                },
                RegistryValueSnapshot {
                    name: "removed".into(),
                    data: RegistryValueData::U32(2),
                },
            ],
            subkeys: Default::default(),
        };
        before.subkeys.insert(
            "old".into(),
            RegistryKeySnapshot {
                key_path: r"HKCU\Software\Fixture\Old".into(),
                view: wcleaner_core::RegistryView::X64,
                values: vec![],
                subkeys: Default::default(),
            },
        );
        let mut after = before.clone();
        after.values.retain(|value| value.name != "removed");
        after.values[1].data = RegistryValueData::U32(3);
        after.values.push(RegistryValueSnapshot {
            name: "added".into(),
            data: RegistryValueData::U64(4),
        });
        after.subkeys.remove("old");
        after.subkeys.insert(
            "new".into(),
            RegistryKeySnapshot {
                key_path: r"HKCU\Software\Fixture\New".into(),
                view: wcleaner_core::RegistryView::X64,
                values: vec![],
                subkeys: Default::default(),
            },
        );
        let diff = diff_registry_snapshots(&before, &after);
        assert_eq!(diff.added_keys.len(), 1);
        assert_eq!(diff.removed_keys.len(), 1);
        assert_eq!(diff.added_values.len(), 1);
        assert_eq!(diff.removed_values.len(), 1);
        assert_eq!(diff.changed_values.len(), 1);
        assert!(diff.changed_values[0].ends_with("\\changed"));
    }

    #[test]
    fn typed_registry_backup_restores_binary_expandable_and_multi_strings() {
        let temp = tempfile::tempdir().unwrap();
        let mut registry = MemoryRegistry {
            fingerprint: "machine".into(),
            snapshot: snapshot(),
            restored: None,
            deleted_selected_values: vec![],
            fail_restore: false,
        };
        let manifest = backup_registry_key(
            &registry,
            &RegistryView::X64,
            r"HKCU\Software\Fixture",
            RegistryBackupContext {
                vault: temp.path(),
                operation_id: "op-registry",
                now_epoch_seconds: 10,
                disk_space_probe: &AllowSpaceProbe,
            },
        )
        .unwrap();
        verify_registry_backup(temp.path(), &manifest.backup_id).unwrap();
        let restored =
            restore_registry_backup(&mut registry, temp.path(), &manifest.backup_id).unwrap();
        assert_eq!(restored, snapshot());
        assert_eq!(registry.restored, Some(snapshot()));
    }

    #[test]
    fn selective_registry_backup_restores_only_selected_values() {
        let temp = tempfile::tempdir().unwrap();
        let mut registry = MemoryRegistry {
            fingerprint: "machine".into(),
            snapshot: snapshot(),
            restored: None,
            deleted_selected_values: vec![],
            fail_restore: false,
        };
        let manifest = backup_registry_values(
            &registry,
            &RegistryView::X64,
            r"HKCU\Software\Fixture",
            &["Word".into(), "Binary".into()],
            RegistryBackupContext {
                vault: temp.path(),
                operation_id: "op-selective-registry",
                now_epoch_seconds: 10,
                disk_space_probe: &AllowSpaceProbe,
            },
        )
        .unwrap();
        assert_eq!(manifest.selected_value_names, vec!["Binary", "Word"]);
        verify_registry_backup(temp.path(), &manifest.backup_id).unwrap();
        restore_registry_backup(&mut registry, temp.path(), &manifest.backup_id).unwrap();
        let restored = registry.restored.unwrap();
        assert_eq!(restored.values.len(), 2);
        assert!(restored.values.iter().any(|value| value.name == "Binary"));
        assert!(restored.values.iter().any(|value| value.name == "Word"));
        assert!(restored.subkeys.is_empty());
    }

    #[test]
    fn selective_registry_restore_restores_missing_values_as_absent() {
        let temp = tempfile::tempdir().unwrap();
        let mut registry = MemoryRegistry {
            fingerprint: "machine".into(),
            snapshot: snapshot(),
            restored: None,
            deleted_selected_values: vec![],
            fail_restore: false,
        };
        let manifest = backup_registry_values(
            &registry,
            &RegistryView::X64,
            r"HKCU\Software\Fixture",
            &["Missing".into()],
            RegistryBackupContext {
                vault: temp.path(),
                operation_id: "op-selective-registry",
                now_epoch_seconds: 10,
                disk_space_probe: &AllowSpaceProbe,
            },
        )
        .unwrap();
        assert_eq!(manifest.selected_value_names, vec!["Missing"]);
        verify_registry_backup(temp.path(), &manifest.backup_id).unwrap();
        restore_registry_backup(&mut registry, temp.path(), &manifest.backup_id).unwrap();
        assert_eq!(registry.deleted_selected_values, vec!["Missing"]);
        assert!(registry.restored.unwrap().values.is_empty());
    }

    #[test]
    fn existing_registry_backup_is_not_overwritten_by_retry() {
        let temp = tempfile::tempdir().unwrap();
        let mut registry = MemoryRegistry {
            fingerprint: "machine".into(),
            snapshot: snapshot(),
            restored: None,
            deleted_selected_values: vec![],
            fail_restore: false,
        };
        let first = backup_registry_key(
            &registry,
            &RegistryView::X64,
            r"HKCU\Software\Fixture",
            RegistryBackupContext {
                vault: temp.path(),
                operation_id: "op-registry-retry",
                now_epoch_seconds: 10,
                disk_space_probe: &AllowSpaceProbe,
            },
        )
        .unwrap();
        registry.snapshot.values[0].data = RegistryValueData::Bytes(vec![9, 9, 9]);
        let second = backup_registry_key(
            &registry,
            &RegistryView::X64,
            r"HKCU\Software\Fixture",
            RegistryBackupContext {
                vault: temp.path(),
                operation_id: "op-registry-retry",
                now_epoch_seconds: 11,
                disk_space_probe: &AllowSpaceProbe,
            },
        )
        .unwrap();
        assert_eq!(first.backup_id, second.backup_id);
        assert_eq!(second.created_epoch_seconds, 10);
        let restored =
            restore_registry_backup(&mut registry, temp.path(), &first.backup_id).unwrap();
        assert_eq!(
            restored.values[0].data,
            RegistryValueData::Bytes(vec![0, 1, 255])
        );
    }

    #[test]
    fn traversal_registry_backup_ids_are_rejected_before_vault_access() {
        let temp = tempfile::tempdir().unwrap();
        assert!(matches!(
            verify_registry_backup(temp.path(), "../outside"),
            Err(RegistryBackupError::InvalidBackupId)
        ));
    }

    #[test]
    fn corrupt_registry_snapshot_fails_verification() {
        let temp = tempfile::tempdir().unwrap();
        let registry = MemoryRegistry {
            fingerprint: "machine".into(),
            snapshot: snapshot(),
            restored: None,
            deleted_selected_values: vec![],
            fail_restore: false,
        };
        let manifest = backup_registry_key(
            &registry,
            &RegistryView::X64,
            r"HKCU\Software\Fixture",
            RegistryBackupContext {
                vault: temp.path(),
                operation_id: "op-registry",
                now_epoch_seconds: 10,
                disk_space_probe: &AllowSpaceProbe,
            },
        )
        .unwrap();
        fs::write(
            registry_backup_root(temp.path(), &manifest.backup_id).join("snapshot.json"),
            "corrupt",
        )
        .unwrap();
        assert!(matches!(
            verify_registry_backup(temp.path(), &manifest.backup_id),
            Err(RegistryBackupError::CorruptBackup)
        ));
    }

    #[test]
    fn full_registry_backup_can_restore_only_reviewed_values() {
        let temp = tempfile::tempdir().unwrap();
        let mut registry = MemoryRegistry {
            fingerprint: "machine".into(),
            snapshot: snapshot(),
            restored: None,
            deleted_selected_values: vec![],
            fail_restore: false,
        };
        let manifest = backup_registry_key(
            &registry,
            &RegistryView::X64,
            r"HKCU\Software\Fixture",
            RegistryBackupContext {
                vault: temp.path(),
                operation_id: "op-full-selective-restore",
                now_epoch_seconds: 10,
                disk_space_probe: &AllowSpaceProbe,
            },
        )
        .unwrap();
        let restored = restore_registry_backup_selected_values(
            &mut registry,
            temp.path(),
            &manifest.backup_id,
            &["Word".into(), "Missing".into()],
        )
        .unwrap();
        assert_eq!(restored.values.len(), 1);
        assert_eq!(restored.values[0].name, "Word");
        assert!(restored.subkeys.is_empty());
        assert_eq!(registry.deleted_selected_values, vec!["Missing"]);
    }

    #[test]
    fn wrong_machine_registry_backup_is_rejected_before_restore() {
        let temp = tempfile::tempdir().unwrap();
        let source = MemoryRegistry {
            fingerprint: "machine-a".into(),
            snapshot: snapshot(),
            restored: None,
            deleted_selected_values: vec![],
            fail_restore: false,
        };
        let mut target = MemoryRegistry {
            fingerprint: "machine-b".into(),
            snapshot: snapshot(),
            restored: None,
            deleted_selected_values: vec![],
            fail_restore: false,
        };
        let manifest = backup_registry_key(
            &source,
            &RegistryView::X64,
            r"HKCU\Software\Fixture",
            RegistryBackupContext {
                vault: temp.path(),
                operation_id: "op-registry",
                now_epoch_seconds: 10,
                disk_space_probe: &AllowSpaceProbe,
            },
        )
        .unwrap();
        assert!(matches!(
            restore_registry_backup(&mut target, temp.path(), &manifest.backup_id),
            Err(RegistryBackupError::WrongMachine)
        ));
        assert!(target.restored.is_none());
    }
}
