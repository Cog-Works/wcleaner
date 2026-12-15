use std::collections::BTreeMap;
use std::fs;
use std::path::Path;
use wcleaner_backup::DiskSpaceProbe;
use wcleaner_backup::registry::{
    ExportedRegistryHive, RegistryBackupContext, RegistryBackupError, RegistryBackupIo,
    RegistryHiveArtifact, RegistryHiveBackupKind, RegistryHiveFormat, RegistryHiveIo,
    RegistryHiveRehearsalItem, RegistryHiveTarget, RegistryKeySnapshot, RegistryValueData,
    RegistryValueSnapshot, backup_registry_hives, backup_registry_key, backup_registry_values,
    list_registry_backups, list_registry_hive_backups, purge_registry_hive_backup,
    rehearse_registry_hive_recovery, restore_registry_backup,
    restore_registry_backup_selected_values, verify_registry_backup, verify_registry_hive_backup,
};
use wcleaner_core::RegistryView;

struct AllowDiskSpace;

impl DiskSpaceProbe for AllowDiskSpace {
    fn ensure_free_space(&self, _vault: &Path, _required_bytes: u64) -> Result<(), String> {
        Ok(())
    }
}

struct DenyDiskSpace;

impl DiskSpaceProbe for DenyDiskSpace {
    fn ensure_free_space(&self, _vault: &Path, required_bytes: u64) -> Result<(), String> {
        Err(format!(
            "insufficient free space for {required_bytes} bytes"
        ))
    }
}

struct SyntheticRegistryStore {
    fingerprint: String,
    account: String,
    keys: BTreeMap<(String, String), RegistryKeySnapshot>,
}

impl SyntheticRegistryStore {
    fn new(fingerprint: &str, account: &str) -> Self {
        Self {
            fingerprint: fingerprint.into(),
            account: account.into(),
            keys: BTreeMap::new(),
        }
    }

    fn key_id(view: &RegistryView, key_path: &str) -> (String, String) {
        let view_str = match view {
            RegistryView::X64 => "x64",
            RegistryView::X86 => "x86",
        };
        (view_str.into(), key_path.to_ascii_lowercase())
    }

    fn insert(&mut self, snapshot: RegistryKeySnapshot) {
        let id = Self::key_id(&snapshot.view, &snapshot.key_path);
        self.keys.insert(id, snapshot);
    }

    fn get(&self, view: &RegistryView, key_path: &str) -> Option<&RegistryKeySnapshot> {
        self.keys.get(&Self::key_id(view, key_path))
    }

    fn remove(&mut self, view: &RegistryView, key_path: &str) {
        self.keys.remove(&Self::key_id(view, key_path));
    }
}

impl RegistryBackupIo for SyntheticRegistryStore {
    fn machine_fingerprint(&self) -> String {
        self.fingerprint.clone()
    }

    fn account_identity(&self) -> Option<String> {
        Some(self.account.clone())
    }

    fn key_exists(&self, view: &RegistryView, key_path: &str) -> Result<bool, String> {
        Ok(self.keys.contains_key(&Self::key_id(view, key_path)))
    }

    fn snapshot_key(
        &self,
        view: &RegistryView,
        key_path: &str,
    ) -> Result<RegistryKeySnapshot, String> {
        self.get(view, key_path)
            .cloned()
            .ok_or_else(|| format!("synthetic key not found: {key_path}"))
    }

    fn restore_key(&mut self, snapshot: &RegistryKeySnapshot) -> Result<(), String> {
        self.insert(snapshot.clone());
        Ok(())
    }

    fn restore_selected_values(
        &mut self,
        snapshot: &RegistryKeySnapshot,
        value_names: &[String],
    ) -> Result<(), String> {
        let id = Self::key_id(&snapshot.view, &snapshot.key_path);
        let entry = self.keys.entry(id).or_insert_with(|| RegistryKeySnapshot {
            key_path: snapshot.key_path.clone(),
            view: snapshot.view.clone(),
            security_descriptor_sddl: snapshot.security_descriptor_sddl.clone(),
            values: Vec::new(),
            subkeys: BTreeMap::new(),
        });
        for name in value_names {
            entry
                .values
                .retain(|existing| !existing.name.eq_ignore_ascii_case(name));
            if let Some(value) = snapshot
                .values
                .iter()
                .find(|candidate| candidate.name.eq_ignore_ascii_case(name))
            {
                entry.values.push(value.clone());
            }
        }
        entry
            .values
            .sort_by_key(|value| value.name.to_ascii_lowercase());
        Ok(())
    }
}

struct SyntheticHiveStore {
    fingerprint: String,
    account: String,
    source_hives: BTreeMap<String, RegistryKeySnapshot>,
    regf_hives: BTreeMap<String, (Vec<u8>, Option<String>)>,
    rehearsed_hives: BTreeMap<String, RegistryKeySnapshot>,
    rehearsed_regf: BTreeMap<String, (Vec<u8>, Option<String>)>,
}

impl SyntheticHiveStore {
    fn new(fingerprint: &str, account: &str) -> Self {
        Self {
            fingerprint: fingerprint.into(),
            account: account.into(),
            source_hives: BTreeMap::new(),
            regf_hives: BTreeMap::new(),
            rehearsed_hives: BTreeMap::new(),
            rehearsed_regf: BTreeMap::new(),
        }
    }
}

impl RegistryHiveIo for SyntheticHiveStore {
    fn machine_fingerprint(&self) -> String {
        self.fingerprint.clone()
    }

    fn account_identity(&self) -> String {
        self.account.clone()
    }

    fn export_hive(
        &self,
        target: &RegistryHiveTarget,
        destination_file: &Path,
    ) -> Result<ExportedRegistryHive, String> {
        if let Some((bytes, sddl)) = self.regf_hives.get(&target.hive_name) {
            fs::write(destination_file, bytes).map_err(|error| error.to_string())?;
            return Ok(ExportedRegistryHive {
                format: RegistryHiveFormat::WindowsRegf,
                security_descriptor_sddl: sddl.clone(),
            });
        }
        let snapshot = self
            .source_hives
            .get(&target.hive_name)
            .ok_or_else(|| format!("synthetic hive not found: {}", target.hive_name))?;
        let payload = serde_json::to_vec_pretty(snapshot).map_err(|error| error.to_string())?;
        fs::write(destination_file, payload).map_err(|error| error.to_string())?;
        Ok(ExportedRegistryHive {
            format: RegistryHiveFormat::SyntheticHive,
            security_descriptor_sddl: snapshot.security_descriptor_sddl.clone(),
        })
    }

    fn restore_hive_to_disposable_target(
        &mut self,
        artifact: &RegistryHiveArtifact,
        hive_file: &Path,
        rehearsal_key_path: &str,
    ) -> Result<RegistryHiveRehearsalItem, String> {
        let bytes = fs::read(hive_file).map_err(|error| error.to_string())?;
        match artifact.format {
            RegistryHiveFormat::WindowsRegf => {
                self.rehearsed_regf.insert(
                    rehearsal_key_path.into(),
                    (bytes, artifact.security_descriptor_sddl.clone()),
                );
                Ok(RegistryHiveRehearsalItem {
                    hive_name: artifact.hive_name.clone(),
                    rehearsal_key_path: rehearsal_key_path.into(),
                    view: artifact.view.clone(),
                    verified: true,
                    restored_value_count: 0,
                    restored_subkey_count: 0,
                    permissions_restored: artifact.security_descriptor_sddl.is_some(),
                    detail: "rehearsed synthetic Windows regf hive payload".into(),
                })
            }
            RegistryHiveFormat::SyntheticHive => {
                let mut snapshot: RegistryKeySnapshot =
                    serde_json::from_slice(&bytes).map_err(|error| error.to_string())?;
                snapshot.key_path = rehearsal_key_path.into();
                let value_count = snapshot.values.len();
                let subkey_count = snapshot.subkeys.len();
                let permissions_restored = snapshot.security_descriptor_sddl.is_some();
                self.rehearsed_hives
                    .insert(rehearsal_key_path.into(), snapshot);
                Ok(RegistryHiveRehearsalItem {
                    hive_name: artifact.hive_name.clone(),
                    rehearsal_key_path: rehearsal_key_path.into(),
                    view: artifact.view.clone(),
                    verified: true,
                    restored_value_count: value_count,
                    restored_subkey_count: subkey_count,
                    permissions_restored,
                    detail: "rehearsed synthetic registry hive snapshot".into(),
                })
            }
        }
    }
}

fn fixture_key_snapshot(key_path: &str, view: RegistryView) -> RegistryKeySnapshot {
    RegistryKeySnapshot {
        key_path: key_path.into(),
        view: view.clone(),
        security_descriptor_sddl: Some("O:SYG:SYD:(A;;KA;;;BA)(A;;KR;;;BU)".into()),
        values: vec![
            RegistryValueSnapshot {
                name: "BinaryBlob".into(),
                data: RegistryValueData::Bytes(vec![0x00, 0x10, 0xFE, 0xFF]),
            },
            RegistryValueSnapshot {
                name: "ExpandPath".into(),
                data: RegistryValueData::ExpandString(r"%ProgramFiles%\FixtureApp\bin".into()),
            },
            RegistryValueSnapshot {
                name: "MultiLines".into(),
                data: RegistryValueData::MultiString(vec![
                    "alpha".into(),
                    "beta-unicode-テスト".into(),
                    "gamma".into(),
                ]),
            },
            RegistryValueSnapshot {
                name: "DwordVal".into(),
                data: RegistryValueData::U32(42),
            },
            RegistryValueSnapshot {
                name: "QwordVal".into(),
                data: RegistryValueData::U64(0x1122_3344_5566_7788),
            },
            RegistryValueSnapshot {
                name: "CustomKind".into(),
                data: RegistryValueData::Other {
                    kind: 12,
                    data: vec![7, 6, 5, 4],
                },
            },
        ],
        subkeys: BTreeMap::from([(
            "Nested".into(),
            RegistryKeySnapshot {
                key_path: format!(r"{key_path}\Nested"),
                view,
                security_descriptor_sddl: Some("O:BAG:SYD:(A;;KA;;;BA)".into()),
                values: vec![RegistryValueSnapshot {
                    name: "ChildString".into(),
                    data: RegistryValueData::String("nested-value".into()),
                }],
                subkeys: BTreeMap::new(),
            },
        )]),
    }
}

#[test]
fn e2e_per_key_and_selective_registry_backup_restores_binary_expandable_multi_string_permissions_and_account()
 {
    let vault = tempfile::tempdir().unwrap();
    let mut store = SyntheticRegistryStore::new("machine-alpha-fp", r"WORKSTATION\alice");
    let target_key = r"HKCU\Software\WCleanerFixture\AppA";
    let unrelated_key = r"HKCU\Software\WCleanerFixture\Unrelated";
    let original = fixture_key_snapshot(target_key, RegistryView::X64);
    let unrelated = RegistryKeySnapshot {
        key_path: unrelated_key.into(),
        view: RegistryView::X64,
        security_descriptor_sddl: Some("O:SYG:SYD:(A;;KA;;;BA)".into()),
        values: vec![RegistryValueSnapshot {
            name: "Keep".into(),
            data: RegistryValueData::String("untouched".into()),
        }],
        subkeys: BTreeMap::new(),
    };
    store.insert(original.clone());
    store.insert(unrelated.clone());

    let context = RegistryBackupContext {
        vault: vault.path(),
        operation_id: "op-e2e-key-01",
        now_epoch_seconds: 1_750_000_000,
        disk_space_probe: &AllowDiskSpace,
    };
    let manifest = backup_registry_key(&store, &RegistryView::X64, target_key, context).unwrap();
    assert_eq!(manifest.account.as_deref(), Some(r"WORKSTATION\alice"));
    assert_eq!(manifest.view, RegistryView::X64);
    verify_registry_backup(vault.path(), &manifest.backup_id).unwrap();

    // Simulate destructive removal of the backed-up key.
    store.remove(&RegistryView::X64, target_key);
    assert!(store.get(&RegistryView::X64, target_key).is_none());

    // Restore full key and confirm all typed values, nested keys, and SDDL permissions round-trip.
    let restored = restore_registry_backup(&mut store, vault.path(), &manifest.backup_id).unwrap();
    assert_eq!(restored, original);
    assert_eq!(store.get(&RegistryView::X64, target_key), Some(&original));
    assert_eq!(
        store.get(&RegistryView::X64, unrelated_key),
        Some(&unrelated)
    );

    // Selective value backup + restore preserves sibling values and subkeys.
    let selective_manifest = backup_registry_values(
        &store,
        &RegistryView::X64,
        target_key,
        &[
            "BinaryBlob".into(),
            "ExpandPath".into(),
            "MultiLines".into(),
        ],
        RegistryBackupContext {
            vault: vault.path(),
            operation_id: "op-e2e-selective-01",
            now_epoch_seconds: 1_750_000_010,
            disk_space_probe: &AllowDiskSpace,
        },
    )
    .unwrap();
    assert_eq!(
        selective_manifest.account.as_deref(),
        Some(r"WORKSTATION\alice")
    );
    // Corrupt the three selected values in the synthetic store while leaving DwordVal intact.
    if let Some(current) = store.keys.get_mut(&SyntheticRegistryStore::key_id(
        &RegistryView::X64,
        target_key,
    )) {
        current.values.retain(|v| v.name == "DwordVal");
        current.values.push(RegistryValueSnapshot {
            name: "ExpandPath".into(),
            data: RegistryValueData::ExpandString("%TEMP%\\mutated".into()),
        });
    }
    restore_registry_backup_selected_values(
        &mut store,
        vault.path(),
        &selective_manifest.backup_id,
        &[
            "BinaryBlob".into(),
            "ExpandPath".into(),
            "MultiLines".into(),
        ],
    )
    .unwrap();
    let after_selective = store.get(&RegistryView::X64, target_key).unwrap();
    assert!(after_selective.values.iter().any(|v| {
        v.name == "BinaryBlob" && v.data == RegistryValueData::Bytes(vec![0x00, 0x10, 0xFE, 0xFF])
    }));
    assert!(after_selective.values.iter().any(|v| {
        v.name == "ExpandPath"
            && v.data == RegistryValueData::ExpandString(r"%ProgramFiles%\FixtureApp\bin".into())
    }));
    assert!(after_selective.values.iter().any(|v| {
        v.name == "MultiLines"
            && v.data
                == RegistryValueData::MultiString(vec![
                    "alpha".into(),
                    "beta-unicode-テスト".into(),
                    "gamma".into(),
                ])
    }));
    assert!(
        after_selective
            .values
            .iter()
            .any(|v| v.name == "DwordVal" && v.data == RegistryValueData::U32(42))
    );
    assert!(after_selective.subkeys.contains_key("Nested"));
}

#[test]
fn e2e_full_hive_backup_verification_and_disposable_whole_hive_recovery_rehearsal() {
    let vault = tempfile::tempdir().unwrap();

    // Also create a per-key backup in the same vault to prove full hive backups are distinguishable.
    let key_store = SyntheticRegistryStore::new("machine-hive-fp", r"LAB\admin");
    let mut key_store = key_store;
    key_store.insert(fixture_key_snapshot(
        r"HKCU\Software\WCleanerFixture\PerKey",
        RegistryView::X64,
    ));
    let per_key_manifest = backup_registry_key(
        &key_store,
        &RegistryView::X64,
        r"HKCU\Software\WCleanerFixture\PerKey",
        RegistryBackupContext {
            vault: vault.path(),
            operation_id: "op-e2e-hive-01",
            now_epoch_seconds: 1_750_000_100,
            disk_space_probe: &AllowDiskSpace,
        },
    )
    .unwrap();

    // Create synthetic multi-hive fixture including a Windows `regf`-headed payload and synthetic snapshots.
    let mut hive_store = SyntheticHiveStore::new("machine-hive-fp", r"LAB\admin");
    let software_hive = fixture_key_snapshot(r"SYNTHETIC\Source\SOFTWARE", RegistryView::X64);
    let user_hive = fixture_key_snapshot(r"SYNTHETIC\Source\NTUSER", RegistryView::X86);
    hive_store
        .source_hives
        .insert("SYNTH_SOFTWARE".into(), software_hive.clone());
    hive_store
        .source_hives
        .insert("SYNTH_USER".into(), user_hive.clone());
    let mut regf_bytes = b"regf".to_vec();
    regf_bytes.extend_from_slice(&[0x01, 0x02, 0x03, 0x04, 0xAA, 0xBB, 0xCC, 0xDD]);
    hive_store.regf_hives.insert(
        "SYNTH_SYSTEM_REGF".into(),
        (regf_bytes.clone(), Some("O:SYG:SYD:(A;;KA;;;SY)".into())),
    );

    let targets = vec![
        RegistryHiveTarget {
            hive_name: "SYNTH_SOFTWARE".into(),
            source_key_path: r"SYNTHETIC\Source\SOFTWARE".into(),
            view: RegistryView::X64,
        },
        RegistryHiveTarget {
            hive_name: "SYNTH_USER".into(),
            source_key_path: r"SYNTHETIC\Source\NTUSER".into(),
            view: RegistryView::X86,
        },
        RegistryHiveTarget {
            hive_name: "SYNTH_SYSTEM_REGF".into(),
            source_key_path: r"SYNTHETIC\Source\SYSTEM".into(),
            view: RegistryView::X64,
        },
    ];

    let hive_manifest = backup_registry_hives(
        &hive_store,
        &targets,
        RegistryHiveBackupKind::Full,
        RegistryBackupContext {
            vault: vault.path(),
            operation_id: "op-e2e-hive-01",
            now_epoch_seconds: 1_750_000_100,
            disk_space_probe: &AllowDiskSpace,
        },
    )
    .unwrap();
    assert_eq!(hive_manifest.kind, RegistryHiveBackupKind::Full);
    assert_eq!(hive_manifest.account, r"LAB\admin");
    assert_eq!(hive_manifest.hives.len(), 3);

    // Retry-safety: mutating source does not overwrite existing verified hive backup.
    hive_store
        .source_hives
        .get_mut("SYNTH_SOFTWARE")
        .unwrap()
        .values
        .clear();
    let retry_manifest = backup_registry_hives(
        &hive_store,
        &targets,
        RegistryHiveBackupKind::Full,
        RegistryBackupContext {
            vault: vault.path(),
            operation_id: "op-e2e-hive-01",
            now_epoch_seconds: 1_750_000_200,
            disk_space_probe: &AllowDiskSpace,
        },
    )
    .unwrap();
    assert_eq!(retry_manifest.backup_id, hive_manifest.backup_id);
    assert_eq!(retry_manifest.created_epoch_seconds, 1_750_000_100);

    // Full hive backups and per-key backups live in separate catalogs.
    let per_key_catalog = list_registry_backups(vault.path()).unwrap();
    let hive_catalog = list_registry_hive_backups(vault.path()).unwrap();
    assert_eq!(per_key_catalog.backups.len(), 1);
    assert_eq!(
        per_key_catalog.backups[0].backup_id,
        per_key_manifest.backup_id
    );
    assert_eq!(hive_catalog.backups.len(), 1);
    assert_eq!(hive_catalog.backups[0].backup_id, hive_manifest.backup_id);
    assert!(hive_catalog.corrupt_backup_ids.is_empty());

    // Verify full hive backup and rehearse whole-hive recovery into a disposable synthetic root.
    let verified = verify_registry_hive_backup(vault.path(), &hive_manifest.backup_id).unwrap();
    assert_eq!(verified, hive_manifest);

    let report = rehearse_registry_hive_recovery(
        &mut hive_store,
        vault.path(),
        &hive_manifest.backup_id,
        r"SYNTHETIC\WCleanerRehearsal\Drill01",
    )
    .unwrap();
    assert!(report.verified);
    assert_eq!(report.hives.len(), 3);

    let restored_software = hive_store
        .rehearsed_hives
        .get(r"SYNTHETIC\WCleanerRehearsal\Drill01\SYNTH_SOFTWARE")
        .unwrap();
    assert_eq!(restored_software.values, software_hive.values);
    assert_eq!(
        restored_software.security_descriptor_sddl,
        software_hive.security_descriptor_sddl
    );
    assert!(restored_software.subkeys.contains_key("Nested"));

    let restored_user = hive_store
        .rehearsed_hives
        .get(r"SYNTHETIC\WCleanerRehearsal\Drill01\SYNTH_USER")
        .unwrap();
    assert_eq!(restored_user.view, RegistryView::X86);
    assert_eq!(restored_user.values, user_hive.values);

    let (restored_regf_bytes, restored_regf_sddl) = hive_store
        .rehearsed_regf
        .get(r"SYNTHETIC\WCleanerRehearsal\Drill01\SYNTH_SYSTEM_REGF")
        .unwrap();
    assert_eq!(restored_regf_bytes, &regf_bytes);
    assert_eq!(
        restored_regf_sddl.as_deref(),
        Some("O:SYG:SYD:(A;;KA;;;SY)")
    );

    // Purging the hive backup leaves the per-key backup intact.
    assert!(purge_registry_hive_backup(vault.path(), &hive_manifest.backup_id).unwrap());
    assert!(
        list_registry_hive_backups(vault.path())
            .unwrap()
            .backups
            .is_empty()
    );
    assert_eq!(
        list_registry_backups(vault.path()).unwrap().backups.len(),
        1
    );
}

#[test]
fn e2e_rejects_corrupt_wrong_machine_unsafe_rehearsal_root_and_low_space_backups() {
    let vault = tempfile::tempdir().unwrap();
    let mut source_hive_store = SyntheticHiveStore::new("machine-a", r"LAB\alice");
    let mut regf_bytes = b"regf".to_vec();
    regf_bytes.extend_from_slice(b"synthetic-hive-payload");
    source_hive_store.regf_hives.insert(
        "SYNTH_REGF".into(),
        (regf_bytes, Some("O:SYG:SYD:(A;;KA;;;BA)".into())),
    );
    let targets = vec![RegistryHiveTarget {
        hive_name: "SYNTH_REGF".into(),
        source_key_path: r"SYNTHETIC\Source\REGF".into(),
        view: RegistryView::X64,
    }];

    // Low disk space fails before creating any backup directory.
    assert!(matches!(
        backup_registry_hives(
            &source_hive_store,
            &targets,
            RegistryHiveBackupKind::Full,
            RegistryBackupContext {
                vault: vault.path(),
                operation_id: "op-low-space",
                now_epoch_seconds: 10,
                disk_space_probe: &DenyDiskSpace,
            },
        ),
        Err(RegistryBackupError::InsufficientSpace(_))
    ));
    assert!(
        list_registry_hive_backups(vault.path())
            .unwrap()
            .backups
            .is_empty()
    );

    // Create a valid hive backup on machine-a.
    let manifest = backup_registry_hives(
        &source_hive_store,
        &targets,
        RegistryHiveBackupKind::SyntheticRehearsal,
        RegistryBackupContext {
            vault: vault.path(),
            operation_id: "op-negative-controls",
            now_epoch_seconds: 20,
            disk_space_probe: &AllowDiskSpace,
        },
    )
    .unwrap();

    // Path traversal ID is rejected before vault access.
    assert!(matches!(
        verify_registry_hive_backup(vault.path(), "../outside"),
        Err(RegistryBackupError::InvalidBackupId)
    ));

    // Unsafe live OS hive roots are refused before any rehearsal write.
    for unsafe_root in [
        "HKLM",
        r"HKLM\SYSTEM",
        r"HKLM\SOFTWARE",
        r"HKLM\SAM",
        r"HKLM\SECURITY",
        r"HKLM\SOFTWARE\Microsoft",
        "HKCU",
        r"HKU\.DEFAULT",
        r"HKCU\Software\..\System",
    ] {
        assert!(
            matches!(
                rehearse_registry_hive_recovery(
                    &mut source_hive_store,
                    vault.path(),
                    &manifest.backup_id,
                    unsafe_root,
                ),
                Err(RegistryBackupError::UnsafeRehearsalTarget(_))
            ),
            "expected unsafe rehearsal root to be rejected: {unsafe_root}"
        );
    }
    assert!(source_hive_store.rehearsed_regf.is_empty());

    // Wrong-machine backup is rejected before any write.
    let mut wrong_machine_store = SyntheticHiveStore::new("machine-b", r"LAB\bob");
    assert!(matches!(
        rehearse_registry_hive_recovery(
            &mut wrong_machine_store,
            vault.path(),
            &manifest.backup_id,
            r"SYNTHETIC\WCleanerRehearsal\WrongMachine",
        ),
        Err(RegistryBackupError::WrongMachine)
    ));
    assert!(wrong_machine_store.rehearsed_regf.is_empty());

    // Tampering with a hive payload triggers CorruptBackup and shows up in corrupt_backup_ids.
    let hive_path =
        wcleaner_backup::registry::registry_hive_backup_root(vault.path(), &manifest.backup_id)
            .join(&manifest.hives[0].relative_file);
    fs::write(&hive_path, b"BAD!tampered-hive-payload").unwrap();

    assert!(matches!(
        verify_registry_hive_backup(vault.path(), &manifest.backup_id),
        Err(RegistryBackupError::CorruptBackup)
    ));
    assert!(matches!(
        rehearse_registry_hive_recovery(
            &mut source_hive_store,
            vault.path(),
            &manifest.backup_id,
            r"SYNTHETIC\WCleanerRehearsal\AfterTamper",
        ),
        Err(RegistryBackupError::CorruptBackup)
    ));
    assert!(source_hive_store.rehearsed_regf.is_empty());
    let catalog = list_registry_hive_backups(vault.path()).unwrap();
    assert!(catalog.backups.is_empty());
    assert_eq!(catalog.corrupt_backup_ids, vec![manifest.backup_id]);
}
