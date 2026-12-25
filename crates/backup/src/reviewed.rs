//! Recovery for individually reviewed leaves. Never remove by a parent selection.
use super::{
    BackupError, DiskSpaceProbe, SecurityMetadataIo, backup_path, is_reparse_point,
    reject_alternate_streams,
};
use crate::registry::{
    RegistryBackupContext, RegistryBackupIo, RegistryKeySnapshot, backup_registry_key,
};
use serde::{Deserialize, Serialize};
use std::{fs, path::Path};
use wcleaner_core::{
    CleanupTarget, ReviewedSource, approval_fingerprint, normalize_path, path_is_within_normalized,
};

#[derive(Debug, Serialize, Deserialize)]
pub enum Outcome {
    Applied { backup_id: String },
    Skipped { reason: String },
    Locked,
    Interrupted,
}

fn is_lock(error: &BackupError) -> bool {
    cfg!(windows)
        && matches!(error, BackupError::Io(e) if matches!(e.raw_os_error(), Some(32 | 33)))
}

fn stale() -> Outcome {
    Outcome::Skipped {
        reason: "changed, missing or unreadable since preview".into(),
    }
}

#[cfg(windows)]
fn file_id(file: &fs::File) -> std::io::Result<String> {
    use std::os::windows::io::AsRawHandle;
    use windows_sys::Win32::Storage::FileSystem::{
        BY_HANDLE_FILE_INFORMATION, GetFileInformationByHandle,
    };
    let mut info = BY_HANDLE_FILE_INFORMATION::default();
    // SAFETY: the file owns a live handle and info is writable for this call.
    if unsafe { GetFileInformationByHandle(file.as_raw_handle(), &mut info) } == 0 {
        return Err(std::io::Error::last_os_error());
    }
    if info.nNumberOfLinks != 1 {
        return Err(std::io::Error::other("shared file"));
    }
    Ok(format!(
        "{}:{}:{}:{}:{}",
        info.dwVolumeSerialNumber,
        info.nFileIndexHigh,
        info.nFileIndexLow,
        info.ftCreationTime.dwHighDateTime,
        info.ftCreationTime.dwLowDateTime
    ))
}

#[cfg(unix)]
fn file_id(file: &fs::File) -> std::io::Result<String> {
    use std::os::unix::fs::MetadataExt;
    let info = file.metadata()?;
    if info.nlink() != 1 {
        return Err(std::io::Error::other("shared file"));
    }
    Ok(format!(
        "{}:{}:{}:{}",
        info.dev(),
        info.ino(),
        info.ctime(),
        info.ctime_nsec()
    ))
}

fn open_leaf(path: &Path, deleting: bool) -> Result<fs::File, BackupError> {
    if !path.is_absolute()
        || path
            .components()
            .any(|c| c == std::path::Component::ParentDir)
    {
        return Err(BackupError::UnsafeBackupPath);
    }
    for ancestor in path.ancestors() {
        if is_reparse_point(&fs::symlink_metadata(ancestor)?) {
            return Err(BackupError::LinkNotSupported(path.display().to_string()));
        }
    }
    let mut options = fs::OpenOptions::new();
    options.read(true);
    #[cfg(windows)]
    if deleting {
        use std::os::windows::fs::OpenOptionsExt;
        use windows_sys::Win32::{
            Foundation::GENERIC_READ,
            Storage::FileSystem::{DELETE, FILE_FLAG_OPEN_REPARSE_POINT, FILE_SHARE_READ},
        };
        options
            .access_mode(GENERIC_READ | DELETE)
            .share_mode(FILE_SHARE_READ)
            .custom_flags(FILE_FLAG_OPEN_REPARSE_POINT);
    }
    #[cfg(not(windows))]
    let _ = deleting;
    let file = options.open(path)?;
    let metadata = file.metadata()?;
    if !metadata.is_file() || is_reparse_point(&metadata) {
        return Err(BackupError::UnsafeBackupPath);
    }
    reject_alternate_streams(path)?;
    Ok(file)
}

fn file_source(path: &str, file: &fs::File) -> Result<ReviewedSource, BackupError> {
    Ok(ReviewedSource::File {
        path: path.into(),
        file_id: file_id(file)?,
        sha256: super::hash_reader(file)?,
    })
}

fn key_source(snapshot: &RegistryKeySnapshot) -> Result<ReviewedSource, String> {
    Ok(ReviewedSource::RegistryKey {
        path: snapshot.key_path.clone(),
        view: snapshot.view.clone(),
        sha256: approval_fingerprint(
            &serde_json::to_vec_pretty(snapshot).map_err(|e| e.to_string())?,
        ),
    })
}

/// Like [`preview`], but a key may have subkeys, which are reviewed as items of
/// their own. Its identity is what it looks like once they are gone. Until
/// then the removal finds something else and leaves the key alone.
pub fn preview_uninstalled(
    target: &CleanupTarget,
    io: &dyn RegistryBackupIo,
) -> Result<ReviewedSource, String> {
    let CleanupTarget::RegistryKey { path, view } = target else {
        return preview(target, io);
    };
    let mut snapshot = io.snapshot_key(view, path)?;
    snapshot.subkeys.clear();
    key_source(&snapshot)
}

pub fn preview(
    target: &CleanupTarget,
    io: &dyn RegistryBackupIo,
) -> Result<ReviewedSource, String> {
    match target {
        CleanupTarget::File { path } => open_leaf(Path::new(path), false)
            .and_then(|file| file_source(path, &file))
            .map_err(|e| e.to_string()),
        CleanupTarget::RegistryKey { path, view } => {
            let snapshot = io.snapshot_key(view, path)?;
            if !snapshot.subkeys.is_empty() {
                return Err("not a leaf".into());
            }
            key_source(&snapshot)
        }
        _ => Err("expected an exclusively owned file or registry leaf".into()),
    }
}

/// Deletes the open, verified file. Its backup exists by now. When Windows
/// refuses, the file is untouched, so one protected file must not keep the
/// other approved items from being removed. Only an unclear result is an error.
fn remove_leaf(file: fs::File, path: &Path) -> Result<Option<Outcome>, String> {
    match crate::junk_delete::delete_open_file(file, path) {
        Ok(_) => Ok(None),
        Err(error) if is_lock(&error) => Ok(Some(Outcome::Locked)),
        Err(BackupError::Io(error)) if error.raw_os_error().is_some() => {
            Ok(Some(Outcome::Skipped {
                reason: format!("Windows refused to delete it: {error}"),
            }))
        }
        Err(error) => Err(error.to_string()),
    }
}

/// An uninstalled program does not need its folders. Windows refuses to remove
/// a folder that still holds something, and restoring a file creates the
/// folders again. Failing here leaves an empty folder and nothing else.
fn remove_empty_folders(file: &Path, root: &str) {
    let root = normalize_path(root);
    for folder in file.ancestors().skip(1) {
        if !path_is_within_normalized(&normalize_path(&folder.to_string_lossy()), &root)
            || !fs::symlink_metadata(folder).is_ok_and(|data| !is_reparse_point(&data))
            || fs::remove_dir(folder).is_err()
        {
            break;
        }
    }
}

/// Reserve the deterministic vault ID before dispatch, even if the worker
/// disconnects after deletion and never returns its receipt.
pub fn backup_id(
    operation_id: &str,
    target: &CleanupTarget,
) -> Result<String, wcleaner_storage::StorageError> {
    if let CleanupTarget::ReviewedLeftover {
        source: ReviewedSource::RegistryKey { path, view, .. },
        ..
    } = target
    {
        return Ok(crate::registry::registry_backup_id(
            operation_id,
            view,
            path,
        ));
    }
    let key = wcleaner_storage::operation_item_key(target)?;
    Ok(wcleaner_core::stable_hex_digest(
        format!("{operation_id}:{key}").as_bytes(),
    ))
}

pub struct Recovery<'a> {
    pub vault: &'a Path,
    pub operation_id: &'a str,
    pub now: u64,
    pub space: &'a dyn DiskSpaceProbe,
    pub security: Option<&'a dyn SecurityMetadataIo>,
    pub registry: &'a dyn RegistryBackupIo,
}

#[cfg(unix)]
fn flush_file(path: &Path) -> std::io::Result<()> {
    fs::File::open(path)?.sync_all()
}

/// Windows only flushes a file that is open for writing, and refuses to open a
/// read-only one that way. The copy of a read-only file is read-only too, so
/// it loses that mark for the moment of the flush.
#[cfg(windows)]
fn flush_file(path: &Path) -> std::io::Result<()> {
    let kept = fs::metadata(path)?.permissions();
    let open = || fs::OpenOptions::new().write(true).open(path);
    if !kept.readonly() {
        return open()?.sync_all();
    }
    let mut writable = kept.clone();
    #[expect(
        clippy::permissions_set_readonly_false,
        reason = "on Windows this only clears the read-only attribute"
    )]
    writable.set_readonly(false);
    fs::set_permissions(path, writable)?;
    let flushed = open().and_then(|file| file.sync_all());
    fs::set_permissions(path, kept)?;
    flushed
}

// Flush both published files, including on reuse after a previous failure.
fn flush_backup(root: &Path, payload: &str) -> Result<(), String> {
    for name in [payload, "manifest.json"] {
        flush_file(&root.join(name)).map_err(|e| format!("backup could not be saved: {e}"))?;
    }
    #[cfg(unix)]
    for directory in root.ancestors().take(2) {
        fs::File::open(directory)
            .and_then(|dir| dir.sync_all())
            .map_err(|e| e.to_string())?;
    }
    Ok(())
}

impl Recovery<'_> {
    pub fn apply(
        &self,
        target: &CleanupTarget,
        revalidate: impl FnOnce() -> Result<bool, String>,
        delete_registry: impl FnOnce(&ReviewedSource) -> Result<bool, String>,
    ) -> Result<Outcome, String> {
        let CleanupTarget::ReviewedLeftover {
            source,
            uninstalled_root,
            ..
        } = target
        else {
            return Err("missing review".into());
        };
        let ReviewedSource::RegistryKey {
            path,
            view,
            sha256: hash,
        } = source
        else {
            let outcome = self.file(target, source, revalidate)?;
            if let (Outcome::Applied { .. }, ReviewedSource::File { path, .. }, Some(root)) =
                (&outcome, source, uninstalled_root)
            {
                remove_empty_folders(Path::new(path), root);
            }
            return Ok(outcome);
        };
        let plain = CleanupTarget::RegistryKey {
            path: path.clone(),
            view: view.clone(),
        };
        if preview(&plain, self.registry).as_ref().ok() != Some(source) {
            if preview_uninstalled(&plain, self.registry).as_ref().ok() == Some(source) {
                return Ok(Outcome::Skipped {
                    reason: "it still has subkeys".into(),
                });
            }
            return Ok(stale());
        }
        let manifest = backup_registry_key(
            self.registry,
            view,
            path,
            RegistryBackupContext {
                vault: self.vault,
                operation_id: self.operation_id,
                now_epoch_seconds: self.now,
                disk_space_probe: self.space,
            },
        )
        .map_err(|e| e.to_string())?;
        if preview(&plain, self.registry).as_ref().ok() != Some(source) {
            return Ok(stale());
        }
        if manifest.snapshot_sha256 != *hash
            || manifest.machine_fingerprint != self.registry.machine_fingerprint()
        {
            return Err("registry backup differs from approval".into());
        }
        flush_backup(
            &crate::registry::registry_backup_root(self.vault, &manifest.backup_id),
            "snapshot.json",
        )?;
        if !revalidate()? || !delete_registry(source)? {
            return Ok(stale());
        }
        Ok(Outcome::Applied {
            backup_id: manifest.backup_id,
        })
    }

    fn file(
        &self,
        target: &CleanupTarget,
        source: &ReviewedSource,
        revalidate: impl FnOnce() -> Result<bool, String>,
    ) -> Result<Outcome, String> {
        let ReviewedSource::File { path, sha256, .. } = source else {
            return Err(BackupError::InvalidManifest.to_string());
        };
        let leaf = Path::new(path);
        let checked_open = |deleting| -> Result<fs::File, Outcome> {
            let classify = |error: BackupError| {
                if is_lock(&error) {
                    Outcome::Locked
                } else {
                    stale()
                }
            };
            let file = open_leaf(leaf, deleting).map_err(classify)?;
            if &file_source(path, &file).map_err(classify)? != source {
                return Err(stale());
            }
            Ok(file)
        };
        if let Err(outcome) = checked_open(false) {
            return Ok(outcome);
        }
        let manifest = match backup_path(
            leaf,
            self.vault,
            self.operation_id,
            target,
            self.now,
            self.space,
            self.security,
        ) {
            Ok(manifest) => manifest,
            Err(error) if is_lock(&error) => return Ok(Outcome::Locked),
            Err(error) => return Err(error.to_string()),
        };
        flush_backup(
            &super::backup_root(self.vault, &manifest.backup_id),
            "content",
        )?;
        if !revalidate()? {
            return Ok(stale());
        }
        let file = match checked_open(true) {
            Ok(file) => file,
            Err(outcome) => return Ok(outcome),
        };
        if manifest.original_is_directory
            || manifest.original_path != *path
            || manifest.operation_id != self.operation_id
            || manifest.item_key
                != wcleaner_storage::operation_item_key(target).map_err(|e| e.to_string())?
            || manifest.entries.len() != 1
            || manifest.entries[0].sha256.as_ref() != Some(sha256)
        {
            return Err(BackupError::InvalidManifest.to_string());
        }
        if let Some(outcome) = remove_leaf(file, leaf)? {
            return Ok(outcome);
        }
        Ok(Outcome::Applied {
            backup_id: manifest.backup_id,
        })
    }
}
