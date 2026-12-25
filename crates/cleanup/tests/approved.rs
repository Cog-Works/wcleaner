//! The engine, journal and vault are real. Only the registry, boot clock,
//! available space and sharing violation are simulated.
use std::{cell::Cell, fs, path::Path, sync::Arc};
use wcleaner_backup::{
    DiskSpaceProbe,
    registry::{RegistryBackupIo, RegistryKeySnapshot, RegistryValueData, RegistryValueSnapshot},
    reviewed::{Outcome, Recovery, preview},
};
use wcleaner_cleanup::Execution;
use wcleaner_core::{
    AccountScope, Approval, CleanupTarget, Confidence, EvidenceKind, InstallEntry, InstallKind,
    OperationPlan, OwnershipEvidence, RegistryView, ReviewedSource, ScanIntensity,
    install_entry_identity_hash, reviewed_owner_matches,
};
use wcleaner_scanner::{
    FileScanRoot, RegistryProvider, RegistryScanRoot,
    review::{Review, ReviewOptions, Tree},
};
use wcleaner_storage::Store;

struct Space(bool);
impl DiskSpaceProbe for Space {
    fn ensure_free_space(&self, _: &Path, _: u64) -> Result<(), String> {
        self.0.then_some(()).ok_or("fixture vault full".into())
    }
}

#[derive(Default)]
struct Registry {
    removed: Cell<bool>,
    changed: Cell<bool>,
}
const KEY: &str = r"hkcu\software\fixture";
impl RegistryProvider for Registry {
    fn subkeys(&self, _: &RegistryView, path: &str) -> Result<Vec<String>, String> {
        assert_eq!(path, KEY);
        Ok(vec![])
    }
    fn values(&self, _: &RegistryView, path: &str) -> Result<Vec<(String, String)>, String> {
        assert_eq!(path, KEY);
        Ok(vec![("fixture".into(), "owned".into())])
    }
}
impl RegistryBackupIo for Registry {
    fn machine_fingerprint(&self) -> String {
        "disposable".into()
    }
    fn account_identity(&self) -> Option<String> {
        Some("fixture-user".into())
    }
    fn key_exists(&self, _: &RegistryView, path: &str) -> Result<bool, String> {
        assert_eq!(path, KEY);
        Ok(!self.removed.get())
    }
    fn snapshot_key(&self, view: &RegistryView, path: &str) -> Result<RegistryKeySnapshot, String> {
        assert_eq!(path, KEY);
        assert!(!self.removed.get());
        Ok(RegistryKeySnapshot {
            key_path: path.into(),
            view: view.clone(),
            security_descriptor_sddl: None,
            subkeys: Default::default(),
            values: vec![RegistryValueSnapshot {
                name: "fixture".into(),
                data: RegistryValueData::U32(self.changed.get().into()),
            }],
        })
    }
    fn restore_key(&mut self, snapshot: &RegistryKeySnapshot) -> Result<(), String> {
        assert_eq!(snapshot.key_path, KEY);
        assert!(self.removed.replace(false));
        Ok(())
    }
}

struct Fixture {
    dir: tempfile::TempDir,
    registry: Registry,
    plan: OperationPlan,
    approval: Approval,
    entry: InstallEntry,
}
impl Fixture {
    fn new() -> Self {
        let dir = tempfile::tempdir_in(".").unwrap();
        let relative = Path::new(dir.path().file_name().unwrap()).join("app");
        fs::create_dir(&relative).unwrap();
        for name in ["a", "b", "c", "keep"] {
            fs::write(relative.join(name), name).unwrap();
        }
        let entry = InstallEntry {
            stable_id: "fixture".into(),
            display_name: "Fixture".into(),
            version: None,
            publisher: None,
            install_location: Some(relative.display().to_string()),
            uninstall_command: None,
            quiet_uninstall_command: None,
            registry_key: Some(KEY.into()),
            product_id: None,
            owner_sid: Some("fixture-user".into()),
            registry_view: Some(RegistryView::X64),
            account_scope: AccountScope::CurrentUser,
            kind: InstallKind::Exe,
            size_bytes: None,
            system_component: false,
            hidden: false,
        };
        let registry = Registry::default();
        let mut review = Review::new(ReviewOptions {
            scope: AccountScope::CurrentUser,
            intensity: ScanIntensity::Safe,
            exclusions: vec![],
        });
        review.scan(
            vec![FileScanRoot::owned_install_path(&relative, "fixture")],
            vec![RegistryScanRoot {
                key_path: KEY.into(),
                view: RegistryView::X64,
                shared_key: false,
                match_terms: vec![],
                evidence: vec![OwnershipEvidence {
                    kind: EvidenceKind::ProductId,
                    confidence: Confidence::High,
                    detail: "fixture".into(),
                }],
            }],
            &registry,
            Arc::default(),
        );
        review.capture_identities(&install_entry_identity_hash(&entry), |target| {
            // Map the scanner's Windows-normalized relative fixture names to
            // native, case-sensitive paths without touching the host registry.
            if let CleanupTarget::File { path } = target {
                let name = path.rsplit('\\').next().unwrap();
                assert!(matches!(name, "a" | "b" | "c" | "keep"));
                return preview(
                    &CleanupTarget::File {
                        path: dir.path().join("app").join(name).display().to_string(),
                    },
                    &registry,
                );
            }
            preview(target, &registry)
        });
        review.select(Tree::Files, None, true);
        let keep = review
            .items(Tree::Files)
            .iter()
            .position(|i| i.name == "keep")
            .unwrap();
        review.select(Tree::Files, Some(keep), false);
        review.select(Tree::Registry, None, true);
        review.approve("review".into(), "fixture-user".into(), 100);
        let (plan, approval) = review.approved(101).unwrap();
        assert_eq!(plan.targets.len(), 4);
        Self {
            dir,
            registry,
            entry,
            plan: plan.clone(),
            approval: approval.clone(),
        }
    }

    fn store(&self) -> Store {
        Store::open(self.dir.path().join("journal.db")).unwrap()
    }
    fn execution(&self, boot: u64) -> Execution<'_> {
        Execution {
            plan: &self.plan,
            approval: &self.approval,
            user_sid: "fixture-user",
            now: boot + 10,
            boot: Some(boot),
        }
    }
    fn apply(&self, index: usize, space: bool) -> Result<Outcome, String> {
        let target = &self.plan.targets[index];
        Recovery {
            vault: &self.dir.path().join("vault"),
            operation_id: &self.plan.id,
            now: 110,
            space: &Space(space),
            security: None,
            registry: &self.registry,
        }
        .apply(
            target,
            || {
                Ok(index != 3 || reviewed_owner_matches(
                    &self.plan,target,std::slice::from_ref(&self.entry)
                ))
            },
            |leaf| {
            assert!(matches!(leaf, wcleaner_core::ReviewedSource::RegistryKey { path, .. } if path == KEY));
            assert!(!self.registry.removed.replace(true));
            Ok(true)
        })
    }
    fn check(&self, name: &str, contents: &str) {
        assert_eq!(
            fs::read_to_string(self.dir.path().join("app").join(name)).unwrap(),
            contents
        );
    }
}

#[test]
fn preview_change_and_reboot_preserve_unselected_data_and_restore_once() {
    let mut f = Fixture::new();
    fs::write(f.dir.path().join("app/a"), "x").unwrap();
    let first = f
        .execution(100)
        .run(
            &mut f.store(),
            false,
            || false,
            |i| {
                if i == 2 {
                    Ok(Outcome::Locked)
                } else {
                    f.apply(i, true)
                }
            },
        )
        .unwrap();
    assert_eq!(
        (
            first.skipped_items,
            first.completed_items,
            first.pending_restart
        ),
        (1, 1, true)
    );
    f.check("a", "x");
    f.check("c", "c");
    assert!(!f.dir.path().join("app/b").exists());
    assert!(!f.registry.removed.get());
    assert!(
        f.execution(200)
            .run(&mut f.store(), true, || false, |_| panic!("reused consent"))
            .is_err()
    );
    f.approval.expires_epoch_seconds += 100;
    assert!(
        f.execution(100)
            .run(&mut f.store(), true, || false, |_| panic!("same boot"))
            .is_err()
    );
    let mut store = f.store();
    let resumed = f
        .execution(200)
        .run(
            &mut store,
            true,
            || false,
            |i| {
                assert!(i >= 2, "replayed terminal item");
                f.apply(i, true)
            },
        )
        .unwrap();
    assert_eq!(resumed.completed_items, 2);
    assert!(f.registry.removed.get());
    assert!(
        f.execution(300)
            .run(&mut store, true, || false, |_| panic!("already done"))
            .is_err()
    );
    let journal = store.operation_journal_entries("review").unwrap();
    assert_eq!(
        journal
            .iter()
            .filter(|e| e.transition == "item:completed")
            .count(),
        3
    );
    assert_eq!(
        journal
            .iter()
            .filter(|e| e.transition == "item:skipped")
            .count(),
        1
    );
    let vault = f.dir.path().join("vault");
    for item in store.all_operation_items("review").unwrap() {
        if item.state == "skipped" {
            continue;
        }
        let result: serde_json::Value = serde_json::from_str(&item.payload_json).unwrap();
        let id = result["backup_id"].as_str().unwrap();
        if item.target_json.contains("RegistryKey") {
            wcleaner_backup::registry::restore_registry_backup(&mut f.registry, &vault, id)
                .unwrap();
        } else {
            wcleaner_backup::restore_backup(&vault, id, None).unwrap();
        }
    }
    f.check("a", "x");
    for name in ["b", "c", "keep"] {
        f.check(name, name);
    }
    assert!(!f.registry.removed.get());
}

#[test]
fn backup_failure_stops_before_removal_and_later_targets() {
    let f = Fixture::new();
    let report = f
        .execution(100)
        .run(
            &mut f.store(),
            false,
            || false,
            |i| {
                assert_eq!(i, 0);
                f.apply(i, false)
            },
        )
        .unwrap();
    assert_eq!(report.failed_items, 1);
    assert_eq!(
        f.store().operation_state("review").unwrap().unwrap(),
        "failed"
    );
    for name in ["a", "b", "c", "keep"] {
        f.check(name, name);
    }
    assert!(!f.registry.removed.get());
}

#[test]
fn cancellation_after_inflight_item_stops_the_batch() {
    let f = Fixture::new();
    let cancel = Cell::new(false);
    let report = f
        .execution(100)
        .run(
            &mut f.store(),
            false,
            || cancel.get(),
            |i| {
                let result = f.apply(i, true);
                cancel.set(true);
                result
            },
        )
        .unwrap();
    assert!(report.cancelled);
    assert_eq!(report.completed_items, 1);
    assert_eq!(
        f.store().operation_state("review").unwrap().unwrap(),
        "cancelled"
    );
    for name in ["b", "c", "keep"] {
        f.check(name, name);
    }
}

#[test]
fn a_second_lock_is_terminal() {
    let mut f = Fixture::new();
    let first = f
        .execution(100)
        .run(&mut f.store(), false, || false, |_| Ok(Outcome::Locked))
        .unwrap();
    assert!(first.pending_restart);
    f.approval.expires_epoch_seconds += 100;
    let second = f
        .execution(200)
        .run(&mut f.store(), true, || false, |_| Ok(Outcome::Locked))
        .unwrap();
    assert_eq!(second.failed_items, 1);
    assert!(
        f.execution(300)
            .run(&mut f.store(), true, || false, |_| panic!("retry limit"))
            .is_err()
    );
    f.check("a", "a");
}

#[test]
fn registry_drift_is_skipped() {
    let f = Fixture::new();
    f.registry.changed.set(true);
    let report = f
        .execution(100)
        .run(&mut f.store(), false, || false, |i| f.apply(i, true))
        .unwrap();
    assert_eq!((report.completed_items, report.skipped_items), (3, 1));
    assert!(!f.registry.removed.get());
    f.check("keep", "keep");
}

#[test]
fn owner_change_after_preview_prevents_registry_mutation() {
    let mut f = Fixture::new();
    f.entry.version = Some("replacement".into());
    let report = f
        .execution(100)
        .run(&mut f.store(), false, || false, |i| f.apply(i, true))
        .unwrap();
    assert_eq!(report.skipped_items, 1);
    assert!(!f.registry.removed.get());
    f.check("keep", "keep");
}

#[test]
fn disconnect_after_removal_protects_backup_and_resumes_only_unstarted_items() {
    let f = Fixture::new();
    let mut store = f.store();
    let mut receipt = None;
    let result = f.execution(100).run(
        &mut store,
        false,
        || false,
        |i| {
            assert!(f.store().lock_cleanup().is_err());
            assert_eq!(i, 0);
            let Outcome::Applied { backup_id } = f.apply(i, true)? else {
                panic!("expected removal")
            };
            receipt = Some(backup_id);
            Ok(Outcome::Interrupted)
        },
    );
    assert!(matches!(
        result,
        Err(wcleaner_cleanup::Error::Interrupted(_))
    ));
    drop(store);
    let mut store = f.store();
    let item = store
        .all_operation_items("review")
        .unwrap()
        .into_iter()
        .find(|i| i.state == "interrupted")
        .unwrap();
    let payload: serde_json::Value = serde_json::from_str(&item.payload_json).unwrap();
    assert_eq!(payload["backup_id"], receipt.unwrap());
    let report = f
        .execution(200)
        .run(
            &mut store,
            true,
            || false,
            |i| {
                assert_ne!(i, 0);
                f.apply(i, true)
            },
        )
        .unwrap();
    assert_eq!((report.skipped_items, report.completed_items), (1, 3));
    f.check("keep", "keep");
}

#[test]
fn low_disk_before_registry_backup_stops_before_registry_mutation() {
    let f = Fixture::new();
    let mut store = f.store();
    let report = f
        .execution(100)
        .run(
            &mut store,
            false,
            || false,
            |i| {
                let registry_target = matches!(
                    &f.plan.targets[i],
                    CleanupTarget::ReviewedLeftover {
                        source: ReviewedSource::RegistryKey { .. },
                        ..
                    }
                );
                f.apply(i, !registry_target)
            },
        )
        .unwrap();
    assert_eq!((report.completed_items, report.failed_items), (3, 1));
    assert_eq!(
        store.operation_state("review").unwrap().as_deref(),
        Some("failed")
    );
    for name in ["a", "b", "c"] {
        assert!(!f.dir.path().join("app").join(name).exists());
    }
    f.check("keep", "keep");
    assert!(!f.registry.removed.get());
    let items = store.all_operation_items("review").unwrap();
    assert_eq!(
        items
            .iter()
            .filter(|item| item.state == "completed")
            .count(),
        3
    );
    let registry_item = items
        .iter()
        .find(|item| item.target_json.contains("RegistryKey"))
        .unwrap();
    assert_eq!(registry_item.state, "failed");
    assert!(registry_item.payload_json.contains("fixture vault full"));
    for entry in fs::read_dir(f.dir.path().join("vault")).unwrap() {
        let name = entry.unwrap().file_name();
        assert!(!name.to_string_lossy().starts_with(".registry-staging"));
    }
}

#[test]
fn backup_manager_restores_subset_then_remainder_after_engine_restart() {
    let mut f = Fixture::new();
    let mut store = f.store();
    let report = f
        .execution(100)
        .run(&mut store, false, || false, |i| f.apply(i, true))
        .unwrap();
    assert_eq!(report.completed_items, 4);
    assert!(f.registry.removed.get());
    for name in ["a", "b", "c"] {
        assert!(!f.dir.path().join("app").join(name).exists());
    }
    f.check("keep", "keep");
    drop(store);

    let vault = f.dir.path().join("vault");
    let database = f.dir.path().join("journal.db");
    let readonly = wcleaner_storage::ReadOnlyStore::open_existing(&database).unwrap();
    let plan = wcleaner_backup::manager::inspect_operation_rollback(
        &readonly,
        &vault,
        "review",
        None,
        &f.registry,
    )
    .unwrap();
    assert_eq!(plan.backups.len(), 4);
    assert_eq!(plan.pending_backup_ids.len(), 4);
    assert!(plan.vendor_changes.is_empty());
    assert!(plan.vendor_reinstall_limit.contains("does not reinstall"));
    let file_backup_id = plan
        .backups
        .iter()
        .find(|backup| {
            backup.kind == wcleaner_backup::manager::RollbackBackupKind::File
                && (backup.source.ends_with("\\a") || backup.source.ends_with("/a"))
        })
        .unwrap()
        .backup_id
        .clone();
    drop(readonly);

    {
        let mut store = f.store();
        let restored = wcleaner_backup::manager::execute_operation_rollback(
            &mut store,
            &vault,
            "review",
            Some(std::slice::from_ref(&file_backup_id)),
            None,
            &mut f.registry,
            300,
        )
        .unwrap();
        assert_eq!(restored.restored_backup_ids, vec![file_backup_id]);
        assert!(!restored.rollback_complete);
    }
    f.check("a", "a");
    assert!(!f.dir.path().join("app").join("b").exists());
    assert!(f.registry.removed.get());

    let mut store = f.store();
    let restored = wcleaner_backup::manager::execute_operation_rollback(
        &mut store,
        &vault,
        "review",
        None,
        None,
        &mut f.registry,
        400,
    )
    .unwrap();
    assert_eq!(restored.restored_backup_ids.len(), 3);
    assert!(restored.rollback_complete);
    assert!(restored.errors.is_empty());
    for name in ["a", "b", "c", "keep"] {
        f.check(name, name);
    }
    assert!(!f.registry.removed.get());
}

#[test]
fn files_of_an_uninstalled_program_take_their_empty_folders_with_them() {
    let f = Fixture::new();
    let gone = f.dir.path().join("app/gone");
    fs::create_dir_all(gone.join("logs/old")).unwrap();
    fs::write(gone.join("logs/old/a.log"), "log").unwrap();
    let remove = |file: &Path| {
        let file = file.canonicalize().unwrap();
        let source = preview(
            &CleanupTarget::File {
                path: file.display().to_string(),
            },
            &f.registry,
        )
        .unwrap();
        let target = CleanupTarget::ReviewedLeftover {
            owner_sha256: install_entry_identity_hash(&f.entry),
            source,
            uninstalled_root: Some(gone.canonicalize().unwrap().display().to_string()),
        };
        let outcome = Recovery {
            vault: &f.dir.path().join("vault"),
            operation_id: "gone",
            now: 110,
            space: &Space(true),
            security: None,
            registry: &f.registry,
        }
        .apply(&target, || Ok(true), |_| panic!("not a key"))
        .unwrap();
        let Outcome::Applied { backup_id } = outcome else {
            panic!("{outcome:?}")
        };
        backup_id
    };

    fs::write(gone.join("other"), "other").unwrap();
    let log = remove(&gone.join("logs/old/a.log"));
    assert!(!gone.join("logs").exists());
    check_file(&gone.join("other"), "other");
    let other = remove(&gone.join("other"));
    assert!(!gone.exists());
    // Nothing above the program's own folder is touched, even when empty.
    f.check("keep", "keep");

    let vault = f.dir.path().join("vault");
    for id in [log, other] {
        wcleaner_backup::restore_backup(&vault, &id, None).unwrap();
    }
    check_file(&gone.join("logs/old/a.log"), "log");
    check_file(&gone.join("other"), "other");
}

fn check_file(path: &Path, contents: &str) {
    assert_eq!(fs::read_to_string(path).unwrap(), contents);
}

#[test]
fn a_read_only_file_is_removed_and_comes_back_read_only() {
    let f = Fixture::new();
    let file = f.dir.path().join("app/readonly");
    fs::write(&file, "x").unwrap();
    let mut permissions = fs::metadata(&file).unwrap().permissions();
    permissions.set_readonly(true);
    fs::set_permissions(&file, permissions).unwrap();
    let file = file.canonicalize().unwrap();
    let target = CleanupTarget::ReviewedLeftover {
        owner_sha256: install_entry_identity_hash(&f.entry),
        source: preview(
            &CleanupTarget::File {
                path: file.display().to_string(),
            },
            &f.registry,
        )
        .unwrap(),
        uninstalled_root: None,
    };
    let vault = f.dir.path().join("vault");
    let apply = |allowed: bool| {
        Recovery {
            vault: &vault,
            operation_id: "readonly",
            now: 110,
            space: &Space(true),
            security: None,
            registry: &f.registry,
        }
        .apply(&target, || Ok(allowed), |_| panic!("not a key"))
        .unwrap()
    };
    // The second call finds the backup that the first one left behind.
    assert!(matches!(apply(false), Outcome::Skipped { .. }));
    check_file(&file, "x");
    let Outcome::Applied { backup_id } = apply(true) else {
        panic!("a read-only file was not removed")
    };
    assert!(!file.exists());
    f.check("keep", "keep");

    wcleaner_backup::restore_backup(&vault, &backup_id, None).unwrap();
    check_file(&file, "x");
    assert!(fs::metadata(&file).unwrap().permissions().readonly());
}

#[test]
fn the_summary_names_the_item_that_got_in_the_way() {
    let run = |outcome: fn(usize) -> Result<Outcome, String>| {
        let f = Fixture::new();
        let report = f
            .execution(100)
            .run(&mut f.store(), false, || false, outcome)
            .unwrap();
        // The journal keeps paths with their items only.
        assert!(!serde_json::json!(report).to_string().contains("denied"));
        report.summary()
    };
    let failed = run(|i| match i {
        0 => Ok(Outcome::Skipped {
            reason: "changed".into(),
        }),
        _ => Err("denied".into()),
    });
    assert!(failed.starts_with("Stopped after failure · 0 removed · 1 skipped"));
    assert!(failed.contains("\nFailed: ") && failed.ends_with("b\ndenied"));

    let skipped = run(|_| {
        Ok(Outcome::Skipped {
            reason: "denied".into(),
        })
    });
    assert!(skipped.starts_with("Finished · 0 removed · 4 skipped"));
    assert!(skipped.contains("a\ndenied\nAnd 3 more."));
}
