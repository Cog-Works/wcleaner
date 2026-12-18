//! End-to-end quarantine scenarios driven through the public backup entry
//! points against synthetic temp-dir fixtures only.

use std::fs;
use std::path::{Path, PathBuf};

use wcleaner_backup::{
    BackupError, DiskSpaceProbe, RecoverableRemoval, RecoverableRemovalContext, RecycleBinIo,
    RecycleBinReceipt, preview_restore_backup, quarantine_path, remove_recoverably, restore_backup,
    restore_backup_selective_with_security, verify_backup,
};
use wcleaner_core::CleanupTarget;

struct AllowSpace;

impl DiskSpaceProbe for AllowSpace {
    fn ensure_free_space(&self, _vault: &Path, _required_bytes: u64) -> Result<(), String> {
        Ok(())
    }
}

/// Moves items into a temp-dir "bin" so fallback ordering can be observed
/// without touching the host Recycle Bin.
struct TempDirBin {
    bin: PathBuf,
    calls: std::cell::Cell<usize>,
    move_item: bool,
}

impl RecycleBinIo for TempDirBin {
    fn recycle(&self, path: &Path) -> Result<RecycleBinReceipt, String> {
        self.calls.set(self.calls.get() + 1);
        let size_bytes = fs::metadata(path).map_err(|e| e.to_string())?.len();
        let recycled = self.bin.join(format!("$R{}", self.calls.get()));
        if self.move_item {
            fs::create_dir_all(&self.bin).map_err(|e| e.to_string())?;
            fs::rename(path, &recycled).map_err(|e| e.to_string())?;
        }
        Ok(RecycleBinReceipt {
            original_path: path.display().to_string(),
            recycled_path: recycled.display().to_string(),
            info_path: self.bin.join("$I1").display().to_string(),
            size_bytes,
        })
    }
}

fn target(path: &Path) -> CleanupTarget {
    let path = path.display().to_string();
    if Path::new(&path).is_dir() {
        CleanupTarget::Directory { path }
    } else {
        CleanupTarget::File { path }
    }
}

fn context<'a>(
    vault: &'a Path,
    bin: Option<&'a dyn RecycleBinIo>,
) -> RecoverableRemovalContext<'a> {
    RecoverableRemovalContext {
        vault,
        operation_id: "op-e2e",
        now_epoch_seconds: 10,
        disk_space_probe: &AllowSpace,
        security_io: None,
        recycle_bin: bin,
    }
}

/// Unicode directory names nested until the full path exceeds MAX_PATH.
fn long_unicode_dir(root: &Path) -> PathBuf {
    let mut dir = root.join("Ünïcødé-日本語-🧹");
    while dir.to_string_lossy().encode_utf16().count() < 320 {
        dir = dir.join("ディレクトリ-répertoire-каталог");
    }
    fs::create_dir_all(&dir).unwrap();
    dir
}

fn tree_snapshot(root: &Path) -> Vec<(String, Option<Vec<u8>>)> {
    let mut items = walk(root)
        .into_iter()
        .map(|path| {
            let relative = path.strip_prefix(root).unwrap().display().to_string();
            let content = path.is_file().then(|| fs::read(&path).unwrap());
            (relative, content)
        })
        .collect::<Vec<_>>();
    items.sort();
    items
}

fn walk(root: &Path) -> Vec<PathBuf> {
    let mut found = Vec::new();
    for entry in fs::read_dir(root).unwrap() {
        let path = entry.unwrap().path();
        if fs::symlink_metadata(&path).unwrap().is_dir() {
            found.extend(walk(&path));
        }
        found.push(path);
    }
    found
}

fn first_vault_content_file(vault: &Path, backup_id: &str) -> PathBuf {
    walk(&vault.join("backups").join(backup_id).join("content"))
        .into_iter()
        .find(|path| path.is_file())
        .unwrap()
}

#[test]
fn long_unicode_tree_round_trips_through_vault() {
    let temp = tempfile::tempdir().unwrap();
    let parent = long_unicode_dir(temp.path());
    let source = parent.join("Programme-Ω");
    fs::create_dir_all(source.join("子目录")).unwrap();
    fs::write(source.join("子目录").join("配置-ü.json"), "{\"κλειδί\":1}").unwrap();
    fs::write(source.join("ファイル.bin"), [0u8, 159, 146, 150]).unwrap();
    let mut readonly = fs::metadata(source.join("ファイル.bin"))
        .unwrap()
        .permissions();
    readonly.set_readonly(true);
    fs::set_permissions(source.join("ファイル.bin"), readonly).unwrap();
    let before = tree_snapshot(&source);
    let vault = temp.path().join("vault");

    let manifest =
        quarantine_path(&source, &vault, "op-e2e", &target(&source), 10, &AllowSpace).unwrap();
    assert!(!source.exists());
    assert_eq!(manifest.original_path, source.display().to_string());

    restore_backup(&vault, &manifest.backup_id, None).unwrap();
    assert_eq!(tree_snapshot(&source), before);
    assert!(
        fs::metadata(source.join("ファイル.bin"))
            .unwrap()
            .permissions()
            .readonly()
    );
}

#[test]
fn retry_refuses_to_delete_file_changed_since_backup() {
    let temp = tempfile::tempdir().unwrap();
    let source = long_unicode_dir(temp.path()).join("設定.ini");
    fs::write(&source, "original").unwrap();
    let vault = temp.path().join("vault");
    let manifest =
        quarantine_path(&source, &vault, "op-e2e", &target(&source), 10, &AllowSpace).unwrap();
    restore_backup(&vault, &manifest.backup_id, None).unwrap();
    fs::write(&source, "newer user edit").unwrap();

    let retried = quarantine_path(&source, &vault, "op-e2e", &target(&source), 11, &AllowSpace);

    assert!(
        matches!(retried, Err(BackupError::SourceChangedSinceBackup(_))),
        "{retried:?}"
    );
    assert_eq!(fs::read_to_string(&source).unwrap(), "newer user edit");
    verify_backup(&vault, &manifest.backup_id).unwrap();
}

#[test]
fn retry_refuses_to_delete_directory_with_new_items() {
    let temp = tempfile::tempdir().unwrap();
    let source = temp.path().join("App Data ü");
    fs::create_dir_all(&source).unwrap();
    fs::write(source.join("cache.db"), "cache").unwrap();
    let vault = temp.path().join("vault");
    let manifest =
        quarantine_path(&source, &vault, "op-e2e", &target(&source), 10, &AllowSpace).unwrap();
    restore_backup(&vault, &manifest.backup_id, None).unwrap();
    fs::write(source.join("new-document.docx"), "created after review").unwrap();

    let retried = quarantine_path(&source, &vault, "op-e2e", &target(&source), 11, &AllowSpace);

    assert!(
        matches!(retried, Err(BackupError::SourceChangedSinceBackup(_))),
        "{retried:?}"
    );
    assert_eq!(
        fs::read_to_string(source.join("new-document.docx")).unwrap(),
        "created after review"
    );
    assert_eq!(
        fs::read_to_string(source.join("cache.db")).unwrap(),
        "cache"
    );
}

#[test]
fn incomplete_vault_copy_blocks_source_deletion() {
    let temp = tempfile::tempdir().unwrap();
    let source = temp.path().join("leftovers");
    fs::create_dir_all(&source).unwrap();
    fs::write(source.join("a.dat"), "complete payload").unwrap();
    let vault = temp.path().join("vault");
    let manifest =
        quarantine_path(&source, &vault, "op-e2e", &target(&source), 10, &AllowSpace).unwrap();
    restore_backup(&vault, &manifest.backup_id, None).unwrap();
    fs::write(
        first_vault_content_file(&vault, &manifest.backup_id),
        "compl",
    )
    .unwrap();

    let retried = quarantine_path(&source, &vault, "op-e2e", &target(&source), 11, &AllowSpace);

    assert!(
        matches!(retried, Err(BackupError::VerificationFailed { .. })),
        "{retried:?}"
    );
    assert_eq!(
        fs::read_to_string(source.join("a.dat")).unwrap(),
        "complete payload"
    );
}

#[test]
fn restore_never_replaces_a_newer_file() {
    let temp = tempfile::tempdir().unwrap();
    let source = long_unicode_dir(temp.path()).join("報告.txt");
    fs::write(&source, "quarantined version").unwrap();
    let vault = temp.path().join("vault");
    let manifest =
        quarantine_path(&source, &vault, "op-e2e", &target(&source), 10, &AllowSpace).unwrap();
    fs::write(&source, "newer file created later").unwrap();

    let restored = restore_backup(&vault, &manifest.backup_id, None);

    assert!(
        matches!(restored, Err(BackupError::RestoreTargetExists(_))),
        "{restored:?}"
    );
    assert_eq!(
        fs::read_to_string(&source).unwrap(),
        "newer file created later"
    );
    verify_backup(&vault, &manifest.backup_id).unwrap();
}

fn link_dir(link: &Path, destination: &Path) {
    #[cfg(unix)]
    std::os::unix::fs::symlink(destination, link).unwrap();
    #[cfg(windows)]
    {
        let status = std::process::Command::new("cmd")
            .args(["/C", "mklink", "/J"])
            .arg(link)
            .arg(destination)
            .status()
            .unwrap();
        assert!(status.success(), "junction fixture could not be created");
    }
}

#[test]
fn redirected_tree_is_never_followed_or_recycled() {
    let temp = tempfile::tempdir().unwrap();
    let outside = temp.path().join("outside-user-data");
    fs::create_dir_all(&outside).unwrap();
    fs::write(outside.join("keep.txt"), "must survive").unwrap();
    let source = temp.path().join("vendor-dir");
    fs::create_dir_all(&source).unwrap();
    fs::write(source.join("leftover.log"), "log").unwrap();
    link_dir(&source.join("redirect"), &outside);
    let vault = temp.path().join("vault");
    let bin = TempDirBin {
        bin: temp.path().join("bin"),
        calls: 0.into(),
        move_item: true,
    };

    let result = remove_recoverably(&source, &target(&source), context(&vault, Some(&bin)));

    assert!(
        matches!(result, Err(BackupError::LinkNotSupported(_))),
        "{result:?}"
    );
    assert_eq!(bin.calls.get(), 0);
    assert_eq!(
        fs::read_to_string(source.join("leftover.log")).unwrap(),
        "log"
    );
    assert_eq!(
        fs::read_to_string(outside.join("keep.txt")).unwrap(),
        "must survive"
    );
    let redirect_root = temp.path().join("redirect-root");
    link_dir(&redirect_root, &outside);
    let result = remove_recoverably(
        &redirect_root,
        &CleanupTarget::Directory {
            path: redirect_root.display().to_string(),
        },
        context(&vault, Some(&bin)),
    );
    assert!(
        matches!(result, Err(BackupError::LinkNotSupported(_))),
        "{result:?}"
    );
    assert_eq!(bin.calls.get(), 0);
    assert_eq!(
        fs::read_to_string(outside.join("keep.txt")).unwrap(),
        "must survive"
    );
}

#[test]
fn verified_vault_is_preferred_over_recycle_bin() {
    let temp = tempfile::tempdir().unwrap();
    let source = temp.path().join("plain.txt");
    fs::write(&source, "plain").unwrap();
    let vault = temp.path().join("vault");
    let bin = TempDirBin {
        bin: temp.path().join("bin"),
        calls: 0.into(),
        move_item: true,
    };

    let result =
        remove_recoverably(&source, &target(&source), context(&vault, Some(&bin))).unwrap();

    assert!(matches!(result, RecoverableRemoval::Vault { .. }));
    assert_eq!(bin.calls.get(), 0);
    assert!(!source.exists());
}

#[cfg(windows)]
fn file_with_alternate_stream(dir: &Path) -> PathBuf {
    let source = dir.join("download-ü.exe");
    fs::write(&source, "main stream").unwrap();
    let mut stream = source.as_os_str().to_owned();
    stream.push(":Zone.Identifier");
    fs::write(PathBuf::from(stream), "[ZoneTransfer]\r\nZoneId=3\r\n").unwrap();
    source
}

#[cfg(windows)]
#[test]
fn alternate_stream_file_falls_back_to_recycle_bin_only_when_available() {
    let temp = tempfile::tempdir().unwrap();
    let source = file_with_alternate_stream(temp.path());
    let vault = temp.path().join("vault");

    let refused = remove_recoverably(&source, &target(&source), context(&vault, None));
    assert!(
        matches!(refused, Err(BackupError::UnsupportedMetadata(_))),
        "{refused:?}"
    );
    assert_eq!(fs::read_to_string(&source).unwrap(), "main stream");

    let bin = TempDirBin {
        bin: temp.path().join("bin"),
        calls: 0.into(),
        move_item: true,
    };
    let recycled =
        remove_recoverably(&source, &target(&source), context(&vault, Some(&bin))).unwrap();
    let RecoverableRemoval::RecycleBin {
        receipt,
        vault_refusal,
    } = recycled
    else {
        panic!("expected recycle bin fallback");
    };
    assert!(
        vault_refusal.contains("alternate stream"),
        "{vault_refusal}"
    );
    assert!(!source.exists());
    let mut moved_stream = std::ffi::OsString::from(&receipt.recycled_path);
    moved_stream.push(":Zone.Identifier");
    assert!(
        fs::read_to_string(PathBuf::from(moved_stream))
            .unwrap()
            .contains("ZoneId=3")
    );
}

#[cfg(windows)]
#[test]
fn recycle_bin_claim_without_move_is_reported_as_failure() {
    let temp = tempfile::tempdir().unwrap();
    let source = file_with_alternate_stream(temp.path());
    let vault = temp.path().join("vault");
    let bin = TempDirBin {
        bin: temp.path().join("bin"),
        calls: 0.into(),
        move_item: false,
    };

    let result = remove_recoverably(&source, &target(&source), context(&vault, Some(&bin)));

    assert!(
        matches!(result, Err(BackupError::RecycleBin(_))),
        "{result:?}"
    );
    assert_eq!(fs::read_to_string(&source).unwrap(), "main stream");
}

#[cfg(windows)]
#[test]
fn hard_linked_file_is_not_quarantined_and_both_links_survive() {
    let temp = tempfile::tempdir().unwrap();
    let source = long_unicode_dir(temp.path()).join("shared.dll");
    fs::write(&source, "shared").unwrap();
    let other = temp.path().join("other-link.dll");
    fs::hard_link(&source, &other).unwrap();
    let vault = temp.path().join("vault");

    let result = remove_recoverably(&source, &target(&source), context(&vault, None));

    assert!(
        matches!(result, Err(BackupError::UnsupportedMetadata(_))),
        "{result:?}"
    );
    assert_eq!(fs::read_to_string(&source).unwrap(), "shared");
    assert_eq!(fs::read_to_string(&other).unwrap(), "shared");
}

#[test]
fn full_and_selective_restore_recreate_empty_nested_directories() {
    let temp = tempfile::tempdir().unwrap();
    let source = temp.path().join("program");
    fs::create_dir_all(source.join("empty").join("nested")).unwrap();
    fs::create_dir_all(source.join("unselected")).unwrap();
    let vault = temp.path().join("vault");
    let manifest = quarantine_path(
        &source,
        &vault,
        "op-empty",
        &target(&source),
        10,
        &AllowSpace,
    )
    .unwrap();

    let full = temp.path().join("full");
    restore_backup(&vault, &manifest.backup_id, Some(&full)).unwrap();
    assert!(full.join("empty").join("nested").is_dir());
    assert!(full.join("unselected").is_dir());

    let partial = temp.path().join("partial");
    fs::create_dir(&partial).unwrap();
    fs::write(partial.join("keep.txt"), b"existing").unwrap();
    let selected = ["empty/nested".to_owned()];
    restore_backup_selective_with_security(
        &vault,
        &manifest.backup_id,
        Some(&partial),
        None,
        Some(&selected),
        true,
    )
    .unwrap();
    assert!(partial.join("empty").join("nested").is_dir());
    assert!(!partial.join("unselected").exists());
    assert_eq!(fs::read(partial.join("keep.txt")).unwrap(), b"existing");

    let conflict = temp.path().join("conflict");
    fs::create_dir(&conflict).unwrap();
    fs::write(conflict.join("empty"), b"existing file").unwrap();
    let preview = preview_restore_backup(
        &vault,
        &manifest.backup_id,
        Some(&conflict),
        Some(&selected),
        true,
    )
    .unwrap();
    assert!(
        preview
            .conflicts
            .contains(&conflict.join("empty").display().to_string())
    );
    let result = restore_backup_selective_with_security(
        &vault,
        &manifest.backup_id,
        Some(&conflict),
        None,
        Some(&selected),
        true,
    );
    assert!(matches!(result, Err(BackupError::RestoreTargetExists(_))));
    assert_eq!(fs::read(conflict.join("empty")).unwrap(), b"existing file");
}
