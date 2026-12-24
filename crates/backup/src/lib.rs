mod in_place;
pub mod junk_delete;
pub mod manager;
pub mod registry;
pub mod reviewed;

use serde::{Deserialize, Serialize};
use sha2::{Digest, Sha256};
use std::fs;
use std::io::{Read, Write};
use std::path::{Component, Path, PathBuf};
use thiserror::Error;
use walkdir::WalkDir;
use wcleaner_core::stable_hex_digest;
use wcleaner_storage::operation_item_key;

const BACKUP_FORMAT_VERSION: u32 = 1;

#[derive(Debug, Error)]
pub enum BackupError {
    #[error(transparent)]
    Io(#[from] std::io::Error),
    #[error(transparent)]
    Json(#[from] serde_json::Error),
    #[error("backup traversal failed: {0}")]
    Traversal(#[from] walkdir::Error),
    #[error(transparent)]
    Storage(#[from] wcleaner_storage::StorageError),
    #[error("links are not quarantined: {0}")]
    LinkNotSupported(String),
    #[error("the reviewed file is no longer a regular file; rescan before retrying")]
    ExpectedRegularFile,
    #[error("backup vault must not contain or be contained by the source")]
    OverlappingVault,
    #[error("backup verification failed for {path}")]
    VerificationFailed { path: String },
    #[error("restore target(s) already exist: {}", .0.join("; "))]
    RestoreTargetExists(Vec<String>),
    #[error("restore target state is unavailable: {0}")]
    RestoreTargetUnavailable(String),
    #[error("backup manifest is invalid or unsupported")]
    InvalidManifest,
    #[error("backup id is invalid")]
    InvalidBackupId,
    #[error("manifest contains an unsafe backup path")]
    UnsafeBackupPath,
    #[error("backup is missing or incomplete")]
    MissingBackup,
    #[error("insufficient backup space: {0}")]
    InsufficientSpace(String),
    #[error("security metadata backup failed: {0}")]
    SecurityMetadata(String),
    #[error("unsupported file metadata: {0}")]
    UnsupportedMetadata(String),
    #[error("invalid secure-erasure target: {0}")]
    InvalidErasureTarget(String),
    #[error("invalid backup vault path: {0}")]
    InvalidVaultPath(String),
    #[error("restore selection matched no backup entries")]
    EmptySelection,
    #[error("source changed since backup; deletion refused: {0}")]
    SourceChangedSinceBackup(String),
    #[error("recycle bin fallback refused: {0}")]
    RecycleBin(String),
}

#[derive(Clone, Copy, Debug, Eq, PartialEq, Serialize, Deserialize)]
pub struct BackupTimestamps {
    #[serde(default)]
    pub created_unix_seconds: Option<i64>,
    #[serde(default)]
    pub created_unix_nanos: Option<u32>,
    pub accessed_unix_seconds: i64,
    pub accessed_unix_nanos: u32,
    pub modified_unix_seconds: i64,
    pub modified_unix_nanos: u32,
}

impl BackupTimestamps {
    fn system_time_parts(time: std::time::SystemTime) -> (i64, u32) {
        match time.duration_since(std::time::SystemTime::UNIX_EPOCH) {
            Ok(duration) => (duration.as_secs() as i64, duration.subsec_nanos()),
            Err(error) => {
                let duration = error.duration();
                if duration.subsec_nanos() == 0 {
                    (-(duration.as_secs() as i64), 0)
                } else {
                    (
                        -(duration.as_secs() as i64) - 1,
                        1_000_000_000 - duration.subsec_nanos(),
                    )
                }
            }
        }
    }

    fn system_time(seconds: i64, nanos: u32) -> std::time::SystemTime {
        let base = if seconds >= 0 {
            std::time::SystemTime::UNIX_EPOCH + std::time::Duration::from_secs(seconds as u64)
        } else {
            std::time::SystemTime::UNIX_EPOCH
                - std::time::Duration::from_secs(seconds.unsigned_abs())
        };
        base + std::time::Duration::from_nanos(u64::from(nanos))
    }

    fn from_metadata(metadata: &fs::Metadata) -> Self {
        let created = metadata.created().ok().map(Self::system_time_parts);
        let accessed = metadata
            .accessed()
            .map(Self::system_time_parts)
            .unwrap_or((0, 0));
        let modified = metadata
            .modified()
            .map(Self::system_time_parts)
            .unwrap_or((0, 0));
        Self {
            created_unix_seconds: created.map(|parts| parts.0),
            created_unix_nanos: created.map(|parts| parts.1),
            accessed_unix_seconds: accessed.0,
            accessed_unix_nanos: accessed.1,
            modified_unix_seconds: modified.0,
            modified_unix_nanos: modified.1,
        }
    }

    fn file_times(&self) -> std::fs::FileTimes {
        std::fs::FileTimes::new()
            .set_accessed(Self::system_time(
                self.accessed_unix_seconds,
                self.accessed_unix_nanos,
            ))
            .set_modified(Self::system_time(
                self.modified_unix_seconds,
                self.modified_unix_nanos,
            ))
    }
}

#[derive(Clone, Debug, Eq, PartialEq, Serialize, Deserialize)]
pub struct BackupEntry {
    pub relative_path: String,
    pub is_directory: bool,
    pub size_bytes: u64,
    pub sha256: Option<String>,
    pub readonly: bool,
    #[serde(default)]
    pub security_descriptor_sddl: Option<String>,
    #[serde(default)]
    pub timestamps: Option<BackupTimestamps>,
}

#[derive(Clone, Debug, Eq, PartialEq, Serialize, Deserialize)]
pub struct BackupManifest {
    pub format_version: u32,
    pub backup_id: String,
    pub operation_id: String,
    pub item_key: String,
    pub original_path: String,
    pub original_is_directory: bool,
    pub entries: Vec<BackupEntry>,
    #[serde(default)]
    pub root_security_descriptor_sddl: Option<String>,
    #[serde(default)]
    pub root_timestamps: Option<BackupTimestamps>,
    pub created_epoch_seconds: u64,
}

impl BackupManifest {
    pub fn load(vault: &Path, backup_id: &str) -> Result<Self, BackupError> {
        validate_backup_id(backup_id)?;
        let manifest: Self = serde_json::from_str(&fs::read_to_string(
            backup_root(vault, backup_id).join("manifest.json"),
        )?)?;
        if manifest.format_version != BACKUP_FORMAT_VERSION || manifest.backup_id != backup_id {
            return Err(BackupError::InvalidManifest);
        }
        for entry in &manifest.entries {
            validate_relative_path(&entry.relative_path)?;
        }
        Ok(manifest)
    }
}

pub trait DiskSpaceProbe {
    fn ensure_free_space(&self, vault: &Path, required_bytes: u64) -> Result<(), String>;
}

pub trait SecurityMetadataIo {
    fn capture_security_descriptor(&self, path: &Path) -> Result<String, String>;
    fn apply_security_descriptor(&self, path: &Path, sddl: &str) -> Result<(), String>;
}

/// Null-terminated UTF-16 path for direct Win32 file calls. Absolute drive and
/// UNC paths get a verbatim prefix so these calls are not limited to MAX_PATH,
/// matching how `std::fs` opens long paths.
#[cfg(windows)]
pub fn win32_path_wide(path: &Path) -> Vec<u16> {
    use std::os::windows::ffi::OsStrExt;
    let absolute = std::path::absolute(path).unwrap_or_else(|_| path.to_path_buf());
    let text = absolute.as_os_str().encode_wide().collect::<Vec<u16>>();
    let utf16 = |value: &str| value.encode_utf16().collect::<Vec<u16>>();
    let mut wide = if text.starts_with(&utf16(r"\\?\")) || text.starts_with(&utf16(r"\\.\")) {
        text
    } else if text.starts_with(&utf16(r"\\")) {
        let mut prefixed = utf16(r"\\?\UNC\");
        prefixed.extend_from_slice(&text[2..]);
        prefixed
    } else if text.len() >= 3 && text[1] == u16::from(b':') && text[2] == u16::from(b'\\') {
        let mut prefixed = utf16(r"\\?\");
        prefixed.extend_from_slice(&text);
        prefixed
    } else {
        text
    };
    wide.push(0);
    wide
}

#[cfg(windows)]
fn filetime_from_unix_parts(
    seconds: i64,
    nanos: u32,
) -> Result<windows_sys::Win32::Foundation::FILETIME, BackupError> {
    const UNIX_EPOCH_IN_FILETIME_TICKS: i128 = 116_444_736_000_000_000;
    let ticks =
        UNIX_EPOCH_IN_FILETIME_TICKS + i128::from(seconds) * 10_000_000 + i128::from(nanos / 100);
    if !(0..=0xffff_ffff_ffff_ffff).contains(&ticks) {
        return Err(BackupError::UnsupportedMetadata(
            "creation timestamp is outside the Windows FILETIME range".into(),
        ));
    }
    let ticks = ticks as u64;
    Ok(windows_sys::Win32::Foundation::FILETIME {
        dwLowDateTime: (ticks & 0xffff_ffff) as u32,
        dwHighDateTime: (ticks >> 32) as u32,
    })
}

#[cfg(windows)]
fn apply_creation_time(path: &Path, timestamps: &BackupTimestamps) -> Result<(), BackupError> {
    use windows_sys::Win32::Foundation::{CloseHandle, INVALID_HANDLE_VALUE};
    use windows_sys::Win32::Storage::FileSystem::{
        CreateFileW, FILE_FLAG_BACKUP_SEMANTICS, FILE_SHARE_DELETE, FILE_SHARE_READ,
        FILE_SHARE_WRITE, FILE_WRITE_ATTRIBUTES, OPEN_EXISTING, SetFileTime,
    };
    let (Some(seconds), Some(nanos)) = (
        timestamps.created_unix_seconds,
        timestamps.created_unix_nanos,
    ) else {
        return Ok(());
    };
    let creation = filetime_from_unix_parts(seconds, nanos)?;
    let wide = win32_path_wide(path);
    // SAFETY: `wide` is null-terminated UTF-16. The handle requests only
    // attribute writes, uses backup semantics so directories can be opened,
    // and is closed exactly once before returning.
    let handle = unsafe {
        CreateFileW(
            wide.as_ptr(),
            FILE_WRITE_ATTRIBUTES,
            FILE_SHARE_READ | FILE_SHARE_WRITE | FILE_SHARE_DELETE,
            std::ptr::null(),
            OPEN_EXISTING,
            FILE_FLAG_BACKUP_SEMANTICS,
            std::ptr::null_mut(),
        )
    };
    if handle == INVALID_HANDLE_VALUE {
        return Err(std::io::Error::last_os_error().into());
    }
    // SAFETY: `handle` is valid and `creation` outlives the synchronous call.
    let result = unsafe { SetFileTime(handle, &creation, std::ptr::null(), std::ptr::null()) };
    // SAFETY: `handle` is a valid file handle closed exactly once.
    unsafe {
        let _ = CloseHandle(handle);
    }
    if result == 0 {
        return Err(std::io::Error::last_os_error().into());
    }
    Ok(())
}

#[cfg(not(windows))]
fn apply_creation_time(_path: &Path, _timestamps: &BackupTimestamps) -> Result<(), BackupError> {
    Ok(())
}

fn capture_security_descriptor(
    security_io: Option<&dyn SecurityMetadataIo>,
    path: &Path,
) -> Result<Option<String>, BackupError> {
    security_io
        .map(|io| {
            io.capture_security_descriptor(path)
                .map_err(BackupError::SecurityMetadata)
        })
        .transpose()
}

/// Check the reviewed leaf without starting a backup or changing its contents.
/// Only this probe can report a source lock that permits the next junk item.
/// A later race or any failure in backup/removal must still stop the operation.
pub fn preflight_junk_file(path: &Path) -> Result<(), BackupError> {
    if !path.is_absolute() || path.components().any(|c| c == Component::ParentDir) {
        return Err(BackupError::UnsafeBackupPath);
    }
    for ancestor in path.ancestors() {
        let metadata = fs::symlink_metadata(ancestor)?;
        if is_reparse_point(&metadata) {
            return Err(BackupError::LinkNotSupported(
                ancestor.display().to_string(),
            ));
        }
        if ancestor == path && !metadata.is_file() {
            return Err(BackupError::ExpectedRegularFile);
        }
    }
    let mut options = fs::OpenOptions::new();
    #[cfg(not(windows))]
    options.read(true);
    #[cfg(windows)]
    {
        use std::os::windows::fs::OpenOptionsExt;
        use windows_sys::Win32::Storage::FileSystem::{
            DELETE, FILE_FLAG_OPEN_REPARSE_POINT, FILE_SHARE_DELETE, FILE_SHARE_READ,
            FILE_SHARE_WRITE,
        };
        // Test the access quarantine removal actually needs without deleting
        // or denying other readers. Shared readers that also allow deletion
        // are not locks; a process holding the file against deletion is.
        options
            .access_mode(DELETE)
            .share_mode(FILE_SHARE_READ | FILE_SHARE_WRITE | FILE_SHARE_DELETE)
            .custom_flags(FILE_FLAG_OPEN_REPARSE_POINT);
    }
    let file = options.open(path)?;
    let metadata = file.metadata()?;
    if !metadata.is_file() || is_reparse_point(&metadata) {
        return Err(BackupError::ExpectedRegularFile);
    }
    Ok(())
}

pub fn quarantine_path(
    source: &Path,
    vault: &Path,
    operation_id: &str,
    item_key_seed: &wcleaner_core::CleanupTarget,
    now_epoch_seconds: u64,
    disk_space_probe: &dyn DiskSpaceProbe,
) -> Result<BackupManifest, BackupError> {
    quarantine_path_with_security(
        source,
        vault,
        operation_id,
        item_key_seed,
        now_epoch_seconds,
        disk_space_probe,
        None,
    )
}

pub fn quarantine_path_with_security(
    source: &Path,
    vault: &Path,
    operation_id: &str,
    item_key_seed: &wcleaner_core::CleanupTarget,
    now_epoch_seconds: u64,
    disk_space_probe: &dyn DiskSpaceProbe,
    security_io: Option<&dyn SecurityMetadataIo>,
) -> Result<BackupManifest, BackupError> {
    let manifest = backup_path(
        source,
        vault,
        operation_id,
        item_key_seed,
        now_epoch_seconds,
        disk_space_probe,
        security_io,
    )?;
    // Some callers use item_key_seed purely as a stable backup identity
    // (including unpacked browser extensions), not as a reviewed target.
    remove_verified_source(source, manifest, false)
}

fn remove_verified_source(
    source: &Path,
    manifest: BackupManifest,
    file_only: bool,
) -> Result<BackupManifest, BackupError> {
    if file_only && manifest.original_is_directory {
        return Err(BackupError::ExpectedRegularFile);
    }
    if source.try_exists()? {
        if manifest.original_is_directory {
            // Pinned, so that the folder can't be reached through a link that
            // appears after the comparison. Links inside are never followed.
            let parent = source.parent().ok_or(BackupError::UnsafeBackupPath)?;
            let _parent = in_place::pin_folder(parent)?;
            ensure_source_matches_backup(source, &manifest)?;
            fs::remove_dir_all(source)?;
        } else {
            remove_matching_file(source, &manifest)?;
        }
    }
    Ok(manifest)
}

/// Deletes the exact file that was compared with the backup, not whatever its
/// name leads to by then.
fn remove_matching_file(source: &Path, manifest: &BackupManifest) -> Result<(), BackupError> {
    let mut options = fs::OpenOptions::new();
    #[cfg(not(windows))]
    options.read(true);
    #[cfg(windows)]
    {
        use std::os::windows::fs::OpenOptionsExt;
        use windows_sys::Win32::{
            Foundation::GENERIC_READ,
            Storage::FileSystem::{DELETE, FILE_FLAG_OPEN_REPARSE_POINT},
        };
        options
            .access_mode(GENERIC_READ | DELETE)
            .custom_flags(FILE_FLAG_OPEN_REPARSE_POINT);
    }
    let file = options.open(source)?;
    let metadata = file.metadata()?;
    if is_reparse_point(&metadata) {
        return Err(BackupError::LinkNotSupported(source.display().to_string()));
    }
    in_place::require_in_place(&file, source)?;
    let entry = manifest
        .entries
        .first()
        .ok_or(BackupError::InvalidManifest)?;
    if !metadata.is_file()
        || metadata.len() != entry.size_bytes
        || Some(hash_reader(&file)?) != entry.sha256
    {
        return Err(BackupError::SourceChangedSinceBackup(format!(
            "{}: content differs from the verified backup",
            source.display()
        )));
    }
    junk_delete::delete_open_file(file, source).map(drop)
}

/// Evidence that the shell moved an item into the Recycle Bin rather than
/// destroying it. `info_path` is the `$I` record naming `original_path`.
#[derive(Clone, Debug, Eq, PartialEq, Serialize, Deserialize)]
pub struct RecycleBinReceipt {
    pub original_path: String,
    pub recycled_path: String,
    pub info_path: String,
    pub size_bytes: u64,
}

pub trait RecycleBinIo {
    /// Move `path` into the Recycle Bin and return verified evidence, or fail
    /// before mutation when the item would be destroyed instead of recycled.
    fn recycle(&self, path: &Path) -> Result<RecycleBinReceipt, String>;
}

#[derive(Clone, Debug, Eq, PartialEq, Serialize)]
#[serde(tag = "disposition", rename_all = "snake_case")]
pub enum RecoverableRemoval {
    Vault {
        manifest: BackupManifest,
    },
    RecycleBin {
        receipt: RecycleBinReceipt,
        vault_refusal: String,
    },
}

/// Remove an approved file or directory recoverably. The verified vault is
/// always tried first. Only when the vault refuses because it cannot preserve
/// the item's metadata (alternate streams, hard links) and has not touched the
/// source is the item handed to the Recycle Bin, which moves it in place.
pub struct RecoverableRemovalContext<'a> {
    pub vault: &'a Path,
    pub operation_id: &'a str,
    pub now_epoch_seconds: u64,
    pub disk_space_probe: &'a dyn DiskSpaceProbe,
    pub security_io: Option<&'a dyn SecurityMetadataIo>,
    pub recycle_bin: Option<&'a dyn RecycleBinIo>,
}

pub fn remove_recoverably(
    source: &Path,
    item_key_seed: &wcleaner_core::CleanupTarget,
    context: RecoverableRemovalContext<'_>,
) -> Result<RecoverableRemoval, BackupError> {
    // A reviewed file must never turn into a recursive removal, including
    // when the source is swapped between the probe and backup or fallback.
    let file_only = matches!(item_key_seed, wcleaner_core::CleanupTarget::File { .. });
    if file_only && source.is_dir() {
        return Err(BackupError::ExpectedRegularFile);
    }
    match backup_path(
        source,
        context.vault,
        context.operation_id,
        item_key_seed,
        context.now_epoch_seconds,
        context.disk_space_probe,
        context.security_io,
    )
    .and_then(|manifest| remove_verified_source(source, manifest, file_only))
    {
        Ok(manifest) => Ok(RecoverableRemoval::Vault { manifest }),
        Err(BackupError::UnsupportedMetadata(vault_refusal)) => {
            let Some(recycle_bin) = context.recycle_bin else {
                return Err(BackupError::UnsupportedMetadata(vault_refusal));
            };
            // Same redirect rules as the vault: never hand a linked tree to the shell.
            let size_bytes = measured_source_bytes(source)?;
            let is_directory = fs::symlink_metadata(source)?.is_dir();
            if is_directory && file_only {
                return Err(BackupError::ExpectedRegularFile);
            }
            let receipt = recycle_bin
                .recycle(source)
                .map_err(BackupError::RecycleBin)?;
            if source.try_exists()? || (!is_directory && receipt.size_bytes != size_bytes) {
                return Err(BackupError::RecycleBin(format!(
                    "{} was not verifiably moved to the Recycle Bin",
                    source.display()
                )));
            }
            Ok(RecoverableRemoval::RecycleBin {
                receipt,
                vault_refusal,
            })
        }
        Err(error) => Err(error),
    }
}

fn ensure_source_matches_backup(
    source: &Path,
    manifest: &BackupManifest,
) -> Result<(), BackupError> {
    let changed = |detail: String| {
        BackupError::SourceChangedSinceBackup(format!("{}: {detail}", source.display()))
    };
    let metadata = fs::symlink_metadata(source)?;
    if is_reparse_point(&metadata) {
        return Err(BackupError::LinkNotSupported(source.display().to_string()));
    }
    if metadata.is_dir() != manifest.original_is_directory {
        return Err(changed("item type changed".into()));
    }
    if !metadata.is_dir() {
        let entry = manifest
            .entries
            .first()
            .ok_or(BackupError::InvalidManifest)?;
        if metadata.len() != entry.size_bytes || Some(hash_file(source)?) != entry.sha256 {
            return Err(changed("content differs from the verified backup".into()));
        }
        return Ok(());
    }
    let mut expected = manifest
        .entries
        .iter()
        .map(|entry| (entry.relative_path.as_str(), entry))
        .collect::<std::collections::BTreeMap<_, _>>();
    for item in WalkDir::new(source).follow_links(false) {
        let item = item?;
        if item.path() == source {
            continue;
        }
        let metadata = fs::symlink_metadata(item.path())?;
        if is_reparse_point(&metadata) {
            return Err(BackupError::LinkNotSupported(
                item.path().display().to_string(),
            ));
        }
        let relative = relative_backup_path(source, item.path())?;
        let Some(entry) = expected.remove(relative.as_str()) else {
            return Err(changed(format!("{relative} appeared after the backup")));
        };
        if entry.is_directory != metadata.is_dir() {
            return Err(changed(format!("{relative} changed type")));
        }
        if !entry.is_directory
            && (metadata.len() != entry.size_bytes || Some(hash_file(item.path())?) != entry.sha256)
        {
            return Err(changed(format!(
                "{relative} differs from the verified backup"
            )));
        }
    }
    Ok(())
}

/// Create a collision-resistant staging directory without deleting any
/// pre-existing entry. Interrupted backups may leave partial staging evidence;
/// retry must allocate a fresh sibling rather than recursively deleting data
/// merely because it has a predictable name inside the vault.
pub(crate) fn create_unique_staging_dir(
    vault: &Path,
    prefix: &str,
    backup_id: &str,
) -> std::io::Result<PathBuf> {
    fs::create_dir_all(vault)?;
    for attempt in 0..100u32 {
        let discriminator = if attempt == 0 {
            String::new()
        } else {
            format!("-{}-{attempt}", std::process::id())
        };
        let candidate = vault.join(format!(".{prefix}-{backup_id}{discriminator}"));
        match fs::create_dir(&candidate) {
            Ok(()) => return Ok(candidate),
            Err(error) if error.kind() == std::io::ErrorKind::AlreadyExists => continue,
            Err(error) => return Err(error),
        }
    }
    Err(std::io::Error::new(
        std::io::ErrorKind::AlreadyExists,
        "unable to allocate a unique backup staging directory",
    ))
}

fn backup_path(
    source: &Path,
    vault: &Path,
    operation_id: &str,
    item_key_seed: &wcleaner_core::CleanupTarget,
    now_epoch_seconds: u64,
    disk_space_probe: &dyn DiskSpaceProbe,
    security_io: Option<&dyn SecurityMetadataIo>,
) -> Result<BackupManifest, BackupError> {
    let item_key = operation_item_key(item_key_seed)?;
    let backup_id = stable_hex_digest(format!("{operation_id}:{item_key}").as_bytes());
    let final_root = backup_root(vault, &backup_id);
    if final_root.join("manifest.json").exists() {
        return verify_backup(vault, &backup_id);
    }
    if !source.exists() {
        return Err(BackupError::MissingBackup);
    }

    in_place::reject_links(source)?;
    let source_meta = fs::symlink_metadata(source)?;
    reject_overlapping_paths(source, vault)?;
    let required_bytes = measured_source_bytes(source)?;
    disk_space_probe
        .ensure_free_space(vault, required_bytes)
        .map_err(BackupError::InsufficientSpace)?;

    let staging = create_unique_staging_dir(vault, "staging", &backup_id)?;
    let staged = stage_backup(StageRequest {
        source,
        source_meta: &source_meta,
        staging: &staging,
        backup_id,
        operation_id,
        item_key,
        now_epoch_seconds,
        security_io,
    });
    let manifest = match staged {
        Ok(manifest) => manifest,
        Err(error) => {
            let _ = fs::remove_dir_all(&staging);
            return Err(error);
        }
    };

    if let Some(parent) = final_root.parent() {
        fs::create_dir_all(parent)?;
    }
    fs::rename(&staging, &final_root)?;

    Ok(manifest)
}

struct StageRequest<'a> {
    source: &'a Path,
    source_meta: &'a fs::Metadata,
    staging: &'a Path,
    backup_id: String,
    operation_id: &'a str,
    item_key: String,
    now_epoch_seconds: u64,
    security_io: Option<&'a dyn SecurityMetadataIo>,
}

fn stage_backup(request: StageRequest<'_>) -> Result<BackupManifest, BackupError> {
    let StageRequest {
        source,
        source_meta,
        staging,
        backup_id,
        operation_id,
        item_key,
        now_epoch_seconds,
        security_io,
    } = request;
    let root_security_descriptor_sddl = capture_security_descriptor(security_io, source)?;
    let root_timestamps = BackupTimestamps::from_metadata(&fs::symlink_metadata(source)?);
    let mut entries = Vec::new();
    if source_meta.is_dir() {
        copy_directory_verified(source, &staging.join("content"), &mut entries, security_io)?;
    } else if source_meta.is_file() {
        copy_file_verified(
            source,
            &staging.join("content"),
            "content",
            &mut entries,
            security_io,
        )?;
    } else {
        return Err(BackupError::LinkNotSupported(source.display().to_string()));
    }

    let manifest = BackupManifest {
        format_version: BACKUP_FORMAT_VERSION,
        backup_id,
        operation_id: operation_id.into(),
        item_key,
        original_path: source.display().to_string(),
        original_is_directory: source_meta.is_dir(),
        entries,
        root_security_descriptor_sddl,
        root_timestamps: Some(root_timestamps),
        created_epoch_seconds: now_epoch_seconds,
    };
    let manifest_json = serde_json::to_string_pretty(&manifest)?;
    fs::write(staging.join("manifest.json"), manifest_json)?;
    // Every copied file was already hash-verified by copy_file_verified;
    // re-reading the same staging payload here is pure duplicate work.
    Ok(manifest)
}

pub fn restore_backup(
    vault: &Path,
    backup_id: &str,
    restore_destination: Option<&Path>,
) -> Result<BackupManifest, BackupError> {
    restore_backup_with_security(vault, backup_id, restore_destination, None)
}

pub fn restore_backup_with_security(
    vault: &Path,
    backup_id: &str,
    restore_destination: Option<&Path>,
    security_io: Option<&dyn SecurityMetadataIo>,
) -> Result<BackupManifest, BackupError> {
    restore_backup_selective_with_security(
        vault,
        backup_id,
        restore_destination,
        security_io,
        None,
        false,
    )
}

#[derive(Clone, Debug, Eq, PartialEq, Serialize)]
pub struct RestorePreview {
    pub backup_id: String,
    pub destination: String,
    pub selected_entry_count: usize,
    pub selected_file_count: usize,
    pub selected_file_bytes: u64,
    pub conflicts: Vec<String>,
    pub root_conflict: bool,
    pub read_only: bool,
}

// Selected existing directories may be merged only after the caller's root
// check has allowed that mode. A file or redirected directory is a conflict.
fn restore_entry_conflicts(target: &Path, is_directory: bool) -> Result<bool, BackupError> {
    match fs::symlink_metadata(target) {
        Ok(meta) => Ok(!is_directory || !meta.is_dir() || is_reparse_point(&meta)),
        Err(error) if error.kind() == std::io::ErrorKind::NotFound => Ok(false),
        Err(error) if error.kind() == std::io::ErrorKind::NotADirectory => Ok(true),
        Err(error) => Err(error.into()),
    }
}

fn entry_selected_by(relative_path: &str, selections: Option<&[String]>) -> bool {
    selections.is_none_or(|selected| {
        selected.iter().any(|selection| {
            relative_path == selection
                || relative_path
                    .strip_prefix(selection.as_str())
                    .is_some_and(|rest| rest.starts_with('/'))
                || selection
                    .strip_prefix(relative_path)
                    .is_some_and(|rest| rest.starts_with('/'))
        })
    })
}

pub fn preview_restore_backup(
    vault: &Path,
    backup_id: &str,
    restore_destination: Option<&Path>,
    selected_relative_paths: Option<&[String]>,
    allow_existing_directory: bool,
) -> Result<RestorePreview, BackupError> {
    let selections = selected_relative_paths
        .map(|paths| {
            paths
                .iter()
                .map(|path| {
                    validate_relative_path(path)?;
                    Ok(path.replace(std::path::MAIN_SEPARATOR, "/"))
                })
                .collect::<Result<Vec<_>, BackupError>>()
        })
        .transpose()?;
    let entry_selected =
        |relative_path: &str| entry_selected_by(relative_path, selections.as_deref());
    let manifest = BackupManifest::load(vault, backup_id)?;
    let root = backup_root(vault, backup_id);
    for entry in manifest
        .entries
        .iter()
        .filter(|entry| entry_selected(&entry.relative_path))
    {
        verify_backup_entry(&root, entry, !manifest.original_is_directory)?;
    }
    let destination = restore_destination
        .map(Path::to_path_buf)
        .unwrap_or_else(|| PathBuf::from(&manifest.original_path));
    let mut conflicts = Vec::new();
    let mut root_conflict = false;
    if destination.exists() {
        let acceptable_existing_directory = manifest.original_is_directory
            && destination.is_dir()
            && allow_existing_directory
            && selections.is_some();
        if !acceptable_existing_directory {
            root_conflict = true;
            conflicts.push(destination.display().to_string());
        }
    }
    let mut selected_entry_count = 0usize;
    let mut selected_file_count = 0usize;
    let mut selected_file_bytes = 0u64;
    for entry in manifest
        .entries
        .iter()
        .filter(|entry| entry_selected(&entry.relative_path))
    {
        selected_entry_count += 1;
        if !entry.is_directory {
            selected_file_count += 1;
            selected_file_bytes = selected_file_bytes.saturating_add(entry.size_bytes);
        }
        let target = if manifest.original_is_directory {
            destination.join(Path::new(&entry.relative_path))
        } else {
            destination.clone()
        };
        if restore_entry_conflicts(&target, entry.is_directory)? {
            conflicts.push(target.display().to_string());
        }
    }
    conflicts.sort();
    conflicts.dedup();
    Ok(RestorePreview {
        backup_id: backup_id.into(),
        destination: destination.display().to_string(),
        selected_entry_count,
        selected_file_count,
        selected_file_bytes,
        conflicts,
        root_conflict,
        read_only: true,
    })
}

pub fn restore_backup_selective_with_security(
    vault: &Path,
    backup_id: &str,
    restore_destination: Option<&Path>,
    security_io: Option<&dyn SecurityMetadataIo>,
    selected_relative_paths: Option<&[String]>,
    allow_existing_directory: bool,
) -> Result<BackupManifest, BackupError> {
    let selections = selected_relative_paths
        .map(|paths| {
            paths
                .iter()
                .map(|path| {
                    validate_relative_path(path)?;
                    Ok(path.replace('\\', "/"))
                })
                .collect::<Result<Vec<_>, BackupError>>()
        })
        .transpose()?;
    let entry_selected =
        |relative_path: &str| entry_selected_by(relative_path, selections.as_deref());
    let manifest = BackupManifest::load(vault, backup_id)?;
    let root = backup_root(vault, backup_id);
    for entry in manifest
        .entries
        .iter()
        .filter(|entry| entry_selected(&entry.relative_path))
    {
        verify_backup_entry(&root, entry, !manifest.original_is_directory)?;
    }
    let destination = restore_destination
        .map(Path::to_path_buf)
        .unwrap_or_else(|| PathBuf::from(&manifest.original_path));
    let mut directories = Vec::new();
    for entry in &manifest.entries {
        if entry.is_directory && entry_selected(&entry.relative_path) {
            directories.push((
                entry.relative_path.clone(),
                entry.security_descriptor_sddl.clone(),
                entry.timestamps,
            ));
        }
    }
    let selected_file_count = manifest
        .entries
        .iter()
        .filter(|entry| !entry.is_directory && entry_selected(&entry.relative_path))
        .count();
    if selections.is_some() && selected_file_count == 0 && directories.is_empty() {
        return Err(BackupError::EmptySelection);
    }

    // The folder that a file came from may belong to somebody without admin
    // rights, who could have replaced it with a link to a protected folder.
    in_place::reject_links(&destination)?;
    if destination.exists() {
        let acceptable_existing_directory = manifest.original_is_directory
            && destination.is_dir()
            && allow_existing_directory
            && selections.is_some();
        if !acceptable_existing_directory {
            return Err(BackupError::RestoreTargetExists(vec![
                destination.display().to_string(),
            ]));
        }
    }

    let mut conflicts = Vec::new();
    for entry in manifest
        .entries
        .iter()
        .filter(|entry| entry_selected(&entry.relative_path))
    {
        let target = if manifest.original_is_directory {
            destination.join(Path::new(&entry.relative_path))
        } else {
            destination.clone()
        };
        if restore_entry_conflicts(&target, entry.is_directory)? {
            conflicts.push(target.display().to_string());
        }
    }
    if !conflicts.is_empty() {
        return Err(BackupError::RestoreTargetExists(conflicts));
    }

    if manifest.original_is_directory {
        fs::create_dir_all(&destination)?;
        // Empty directories have no file copy to create them. Materialize the
        // reviewed structure before metadata is restored, just like file parents.
        directories.sort_by_key(|(relative, _, _)| Path::new(relative).components().count());
        for (relative, _, _) in &directories {
            fs::create_dir_all(destination.join(relative))?;
        }
    } else if let Some(parent) = destination.parent() {
        fs::create_dir_all(parent)?;
    }

    let mut security_restores = Vec::new();
    let mut timestamp_restores = Vec::new();
    let apply_metadata = |path: &Path,
                          timestamps: Option<BackupTimestamps>,
                          sddl: Option<&str>|
     -> Result<(), BackupError> {
        if let Some(timestamps) = timestamps {
            apply_creation_time(path, &timestamps)?;
            fs::set_times(path, timestamps.file_times())?;
        }
        if let (Some(io), Some(sddl)) = (security_io, sddl) {
            io.apply_security_descriptor(path, sddl)
                .map_err(BackupError::SecurityMetadata)?;
        }
        Ok(())
    };
    for entry in manifest
        .entries
        .iter()
        .filter(|entry| !entry.is_directory && entry_selected(&entry.relative_path))
    {
        let source = if manifest.original_is_directory {
            root.join("content").join(Path::new(&entry.relative_path))
        } else {
            root.join("content")
        };
        let target = if manifest.original_is_directory {
            destination.join(Path::new(&entry.relative_path))
        } else {
            destination.clone()
        };
        if let Some(parent) = target.parent() {
            fs::create_dir_all(parent)?;
        }
        // While this file is open, `target` can't lead anywhere else, so its
        // attributes and permissions reach the same file as its contents.
        let mut restored = in_place::create_new_file(&target)?;
        std::io::copy(&mut fs::File::open(&source)?, &mut restored)?;
        std::io::Seek::rewind(&mut restored)?;
        if Some(hash_reader(&restored)?) != entry.sha256 {
            return Err(BackupError::VerificationFailed {
                path: target.display().to_string(),
            });
        }
        // Carries hidden and similar attributes over, too.
        let mut permissions = fs::metadata(&source)?.permissions();
        if entry.readonly {
            permissions.set_readonly(true);
        }
        fs::set_permissions(&target, permissions)?;
        apply_metadata(
            &target,
            entry.timestamps,
            entry.security_descriptor_sddl.as_deref(),
        )?;
        if !manifest.original_is_directory {
            // The manifest describes a single file as its own root, too.
            apply_metadata(
                &target,
                manifest.root_timestamps,
                manifest.root_security_descriptor_sddl.as_deref(),
            )?;
        }
        // Closing a file that was written to can update its times, unless they
        // were set through that same handle.
        if let Some(timestamps) = entry.timestamps {
            restored.set_times(timestamps.file_times())?;
        }
    }
    for (relative, sddl, timestamps) in directories {
        let path = destination.join(Path::new(&relative));
        if let Some(timestamps) = timestamps {
            timestamp_restores.push((path.clone(), timestamps));
        }
        if let Some(sddl) = sddl {
            security_restores.push((path, sddl));
        }
    }
    if manifest.original_is_directory {
        if let Some(timestamps) = manifest.root_timestamps {
            timestamp_restores.push((destination.clone(), timestamps));
        }
        if let Some(sddl) = &manifest.root_security_descriptor_sddl {
            security_restores.push((destination.clone(), sddl.clone()));
        }
    }
    timestamp_restores.sort_by_key(|(path, _)| std::cmp::Reverse(path.components().count()));
    for (path, timestamps) in timestamp_restores {
        let _folder = in_place::pin_folder(&path)?;
        apply_metadata(&path, Some(timestamps), None)?;
    }
    security_restores.sort_by_key(|(path, _)| std::cmp::Reverse(path.components().count()));
    for (path, sddl) in security_restores {
        let _folder = in_place::pin_folder(&path)?;
        apply_metadata(&path, None, Some(&sddl))?;
    }
    Ok(manifest)
}

#[derive(Clone, Debug, Eq, PartialEq, serde::Serialize)]
pub struct BackupCatalog {
    pub backups: Vec<BackupManifest>,
    pub corrupt_backup_ids: Vec<String>,
}

#[derive(Clone, Debug, Eq, PartialEq, serde::Serialize, serde::Deserialize)]
pub struct FileCopyBackup {
    pub backup_id: String,
    pub source_path: String,
    pub file_name: String,
    pub sha256: String,
    pub bytes: u64,
    pub created_epoch_seconds: u64,
}

fn file_copy_root(vault: &Path, backup_id: &str) -> std::path::PathBuf {
    vault.join("file-copies").join(backup_id)
}

// File-copy manifests historically store `stable_hex_digest` (FNV-1a) in
// `sha256`; keep streaming that same digest so existing manifests stay valid.
fn update_stable_digest(hash: &mut u64, bytes: &[u8]) {
    for byte in bytes {
        *hash ^= u64::from(*byte);
        *hash = hash.wrapping_mul(0x100000001b3);
    }
}

fn stable_digest_hex(hash: u64) -> String {
    format!("{hash:016x}")
}

fn stable_hash_file(path: &Path) -> Result<String, BackupError> {
    let mut file = fs::File::open(path)?;
    let mut hash = 0xcbf29ce484222325u64;
    let mut buffer = [0u8; 64 * 1024];
    loop {
        let read = file.read(&mut buffer)?;
        if read == 0 {
            break;
        }
        update_stable_digest(&mut hash, &buffer[..read]);
    }
    Ok(stable_digest_hex(hash))
}

fn copy_file_with_hash(source: &Path, destination: &Path) -> Result<(String, u64), BackupError> {
    let mut input = fs::File::open(source)?;
    let mut output = fs::OpenOptions::new()
        .write(true)
        .create_new(true)
        .open(destination)?;
    let mut hash = 0xcbf29ce484222325u64;
    let mut buffer = [0u8; 64 * 1024];
    let mut total = 0u64;
    loop {
        let read = input.read(&mut buffer)?;
        if read == 0 {
            break;
        }
        update_stable_digest(&mut hash, &buffer[..read]);
        output.write_all(&buffer[..read])?;
        total = total.saturating_add(read as u64);
    }
    output.sync_all()?;
    Ok((stable_digest_hex(hash), total))
}

fn write_file_durable(path: &Path, bytes: &[u8]) -> Result<(), BackupError> {
    let mut file = fs::OpenOptions::new()
        .write(true)
        .create_new(true)
        .open(path)?;
    file.write_all(bytes)?;
    file.sync_all()?;
    Ok(())
}

pub fn backup_file_copy(
    source: &Path,
    vault: &Path,
    operation_id: &str,
    item_key_seed: &wcleaner_core::CleanupTarget,
    now_epoch_seconds: u64,
) -> Result<FileCopyBackup, BackupError> {
    if !source.is_file() {
        return Err(BackupError::MissingBackup);
    }
    in_place::reject_links(source)?;
    reject_overlapping_paths(source, vault)?;
    let file_name = source
        .file_name()
        .and_then(|name| name.to_str())
        .ok_or_else(|| BackupError::InvalidVaultPath("source file name is unavailable".into()))?
        .to_string();
    let item_key = operation_item_key(item_key_seed)?;
    let backup_id = stable_hex_digest(format!("copy:{operation_id}:{item_key}").as_bytes());
    let root = file_copy_root(vault, &backup_id);
    let manifest_path = root.join("copy-manifest.json");
    // Verify an existing copy before touching the source payload again.
    if manifest_path.exists() {
        return load_file_copy_manifest(vault, &backup_id);
    }
    if root.exists() {
        return Err(BackupError::InvalidVaultPath(format!(
            "incomplete or corrupt file-copy backup root already exists at {}; inspect or purge it explicitly rather than deleting it implicitly",
            root.display()
        )));
    }
    let staging = create_unique_staging_dir(vault, "copy-staging", &backup_id)?;
    let (sha256, bytes) = match copy_file_with_hash(source, &staging.join(&file_name)) {
        Ok(result) => result,
        Err(error) => {
            let _ = fs::remove_dir_all(&staging);
            return Err(error);
        }
    };
    let record = FileCopyBackup {
        backup_id: backup_id.clone(),
        source_path: source.display().to_string(),
        file_name: file_name.clone(),
        sha256,
        bytes,
        created_epoch_seconds: now_epoch_seconds,
    };
    let manifest_json =
        serde_json::to_string_pretty(&record).map_err(|_| BackupError::InvalidManifest)?;
    if let Err(error) = write_file_durable(
        &staging.join("copy-manifest.json"),
        manifest_json.as_bytes(),
    ) {
        let _ = fs::remove_dir_all(&staging);
        return Err(error);
    }
    if let Some(parent) = root.parent()
        && let Err(error) = fs::create_dir_all(parent)
    {
        let _ = fs::remove_dir_all(&staging);
        return Err(error.into());
    }
    if let Err(error) = fs::rename(&staging, &root) {
        let _ = fs::remove_dir_all(&staging);
        return Err(error.into());
    }
    // Independently verify the published payload by streaming it again.
    let verified_path = root.join(&record.file_name);
    let metadata = fs::symlink_metadata(&verified_path)?;
    if !metadata.file_type().is_file()
        || metadata.len() != record.bytes
        || stable_hash_file(&verified_path)? != record.sha256
    {
        return Err(BackupError::InvalidManifest);
    }
    Ok(record)
}

fn valid_file_copy_file_name(file_name: &str) -> bool {
    !file_name.is_empty()
        && !matches!(file_name, "." | "..")
        && !file_name
            .chars()
            .any(|character| character.is_control() || matches!(character, '/' | '\\'))
}

fn load_file_copy_backup_manifest(
    vault: &Path,
    backup_id: &str,
) -> Result<FileCopyBackup, BackupError> {
    validate_backup_id(backup_id)?;
    let root = file_copy_root(vault, backup_id);
    let manifest_path = root.join("copy-manifest.json");
    if !manifest_path.exists() {
        return Err(BackupError::MissingBackup);
    }
    let record: FileCopyBackup = serde_json::from_str(&fs::read_to_string(&manifest_path)?)
        .map_err(|_| BackupError::InvalidManifest)?;
    if record.backup_id != backup_id || !valid_file_copy_file_name(&record.file_name) {
        return Err(BackupError::InvalidManifest);
    }
    Ok(record)
}

fn load_file_copy_manifest(vault: &Path, backup_id: &str) -> Result<FileCopyBackup, BackupError> {
    let record = load_file_copy_backup_manifest(vault, backup_id)?;
    let root = file_copy_root(vault, backup_id);
    let stored_path = root.join(&record.file_name);
    let metadata = fs::symlink_metadata(&stored_path)?;
    if !metadata.file_type().is_file() || metadata.len() != record.bytes {
        return Err(BackupError::InvalidManifest);
    }
    if stable_hash_file(&stored_path)? != record.sha256 {
        return Err(BackupError::InvalidManifest);
    }
    Ok(record)
}

fn load_file_copy_backup(
    vault: &Path,
    backup_id: &str,
) -> Result<(FileCopyBackup, Vec<u8>), BackupError> {
    let record = load_file_copy_manifest(vault, backup_id)?;
    let stored = fs::read(file_copy_root(vault, backup_id).join(&record.file_name))?;
    if stable_hex_digest(&stored) != record.sha256 || stored.len() as u64 != record.bytes {
        return Err(BackupError::InvalidManifest);
    }
    Ok((record, stored))
}

pub fn read_file_copy_backup(vault: &Path, backup_id: &str) -> Result<Vec<u8>, BackupError> {
    load_file_copy_backup(vault, backup_id).map(|(_, stored)| stored)
}

fn create_unique_restore_stage(
    destination: &Path,
) -> Result<(std::path::PathBuf, fs::File), BackupError> {
    let parent = destination
        .parent()
        .filter(|parent| !parent.as_os_str().is_empty())
        .unwrap_or_else(|| Path::new("."));
    in_place::reject_links(destination)?;
    let file_name = destination
        .file_name()
        .and_then(|name| name.to_str())
        .unwrap_or("restore");
    for attempt in 0..100u32 {
        let candidate = parent.join(format!(
            ".{file_name}.wcleaner-restore-{}-{attempt}",
            std::process::id()
        ));
        match fs::OpenOptions::new()
            .write(true)
            .create_new(true)
            .open(&candidate)
        {
            Ok(file) => {
                in_place::require_in_place(&file, &candidate)?;
                return Ok((candidate, file));
            }
            Err(error) if error.kind() == std::io::ErrorKind::AlreadyExists => continue,
            Err(error) => return Err(error.into()),
        }
    }
    Err(std::io::Error::new(
        std::io::ErrorKind::AlreadyExists,
        "unable to allocate a unique restore staging file",
    )
    .into())
}

/// Restore a copy-only backup to its recorded source path. An absent
/// destination is restored through a durable same-directory staged file and
/// rename. Existing identical bytes are accepted without rewriting; existing
/// different bytes or a non-regular destination are refused so newer data is
/// never overwritten implicitly.
#[cfg(windows)]
fn replace_file_atomically(staged: &Path, destination: &Path) -> Result<(), BackupError> {
    use std::os::windows::ffi::OsStrExt as _;
    use windows_sys::Win32::Storage::FileSystem::{
        MOVEFILE_REPLACE_EXISTING, MOVEFILE_WRITE_THROUGH, MoveFileExW,
    };
    let source: Vec<u16> = staged
        .as_os_str()
        .encode_wide()
        .chain(std::iter::once(0))
        .collect();
    let target: Vec<u16> = destination
        .as_os_str()
        .encode_wide()
        .chain(std::iter::once(0))
        .collect();
    // SAFETY: both pointers are valid null-terminated UTF-16 buffers for the
    // duration of the call. MoveFileExW with REPLACE_EXISTING atomically swaps
    // the staged file into place and leaves the original on failure.
    let result = unsafe {
        MoveFileExW(
            source.as_ptr(),
            target.as_ptr(),
            MOVEFILE_REPLACE_EXISTING | MOVEFILE_WRITE_THROUGH,
        )
    };
    if result == 0 {
        Err(std::io::Error::last_os_error().into())
    } else {
        Ok(())
    }
}

#[cfg(not(windows))]
fn replace_file_atomically(staged: &Path, destination: &Path) -> Result<(), BackupError> {
    fs::rename(staged, destination)?;
    Ok(())
}

/// Move a staged restore into a destination that did not exist at the check.
/// Failing when the destination appeared concurrently prevents overwriting
/// newer data, unlike a replacing rename.
#[cfg(windows)]
fn persist_new_file_atomically(staged: &Path, destination: &Path) -> Result<(), BackupError> {
    use std::os::windows::ffi::OsStrExt as _;
    use windows_sys::Win32::Storage::FileSystem::{MOVEFILE_WRITE_THROUGH, MoveFileExW};
    let source: Vec<u16> = staged
        .as_os_str()
        .encode_wide()
        .chain(std::iter::once(0))
        .collect();
    let target: Vec<u16> = destination
        .as_os_str()
        .encode_wide()
        .chain(std::iter::once(0))
        .collect();
    // SAFETY: both pointers are valid null-terminated UTF-16 buffers for the
    // duration of the call. Without REPLACE_EXISTING, MoveFileExW fails if the
    // destination already exists, so a concurrently created file survives.
    let result = unsafe { MoveFileExW(source.as_ptr(), target.as_ptr(), MOVEFILE_WRITE_THROUGH) };
    if result == 0 {
        Err(std::io::Error::last_os_error().into())
    } else {
        Ok(())
    }
}

#[cfg(not(windows))]
fn persist_new_file_atomically(staged: &Path, destination: &Path) -> Result<(), BackupError> {
    fs::hard_link(staged, destination)?;
    let _ = fs::remove_file(staged);
    Ok(())
}

/// Outcome of an explicit copy-only restore. `safety_backup_id` is present
/// when an existing differing file was copied into the vault before replacement.
#[derive(Clone, Debug, Eq, PartialEq, serde::Serialize, serde::Deserialize)]
pub struct RestoredFileCopy {
    pub destination: PathBuf,
    pub safety_backup_id: Option<String>,
}

/// Explicitly replace an existing differing copy-only restore target after
/// first capturing its current bytes in the vault. The replacement is staged
/// beside the destination and atomically swapped. Callers must separately
/// confirm that any application using the file is stopped.
pub fn restore_file_copy_backup_replacing(
    vault: &Path,
    backup_id: &str,
    safety_operation_id: &str,
    now_epoch_seconds: u64,
) -> Result<RestoredFileCopy, BackupError> {
    let record = load_file_copy_manifest(vault, backup_id)?;
    let destination = PathBuf::from(&record.source_path);
    let safety_backup_id = match fs::symlink_metadata(&destination) {
        Ok(metadata) => {
            if !metadata.file_type().is_file() || is_reparse_point(&metadata) {
                return Err(BackupError::RestoreTargetUnavailable(
                    "replacement destination is not a regular non-redirected file".into(),
                ));
            }
            if metadata.len() == record.bytes && stable_hash_file(&destination)? == record.sha256 {
                return Ok(RestoredFileCopy {
                    destination,
                    safety_backup_id: None,
                });
            }
            let safety_seed = wcleaner_core::CleanupTarget::File {
                path: destination.display().to_string(),
            };
            let safety = backup_file_copy(
                &destination,
                vault,
                safety_operation_id,
                &safety_seed,
                now_epoch_seconds,
            )?;
            Some(safety.backup_id)
        }
        Err(error) if error.kind() == std::io::ErrorKind::NotFound => None,
        Err(error) => return Err(error.into()),
    };
    if safety_backup_id.is_none() {
        return Ok(RestoredFileCopy {
            destination: restore_file_copy_backup(vault, backup_id)?,
            safety_backup_id: None,
        });
    }

    let stored_path = file_copy_root(vault, backup_id).join(&record.file_name);
    let (stage_path, mut stage_file) = create_unique_restore_stage(&destination)?;
    let copied = (|| -> Result<(), BackupError> {
        let mut input = fs::File::open(&stored_path)?;
        let mut hash = 0xcbf29ce484222325u64;
        let mut buffer = [0u8; 64 * 1024];
        let mut total = 0u64;
        loop {
            let read = input.read(&mut buffer)?;
            if read == 0 {
                break;
            }
            update_stable_digest(&mut hash, &buffer[..read]);
            stage_file.write_all(&buffer[..read])?;
            total = total.saturating_add(read as u64);
        }
        if stable_digest_hex(hash) != record.sha256 || total != record.bytes {
            return Err(BackupError::InvalidManifest);
        }
        stage_file.sync_all()?;
        Ok(())
    })();
    if let Err(error) = copied {
        let _ = fs::remove_file(&stage_path);
        return Err(error);
    }
    // Still open here: that keeps the folder where it was checked.
    let replaced = replace_file_atomically(&stage_path, &destination);
    drop(stage_file);
    if let Err(error) = replaced {
        let _ = fs::remove_file(&stage_path);
        return Err(error);
    }
    Ok(RestoredFileCopy {
        destination,
        safety_backup_id,
    })
}

pub fn restore_file_copy_backup(
    vault: &Path,
    backup_id: &str,
) -> Result<std::path::PathBuf, BackupError> {
    let record = load_file_copy_manifest(vault, backup_id)?;
    let destination = std::path::PathBuf::from(&record.source_path);
    match fs::symlink_metadata(&destination) {
        Ok(metadata) => {
            if metadata.is_file() && !is_reparse_point(&metadata) && metadata.len() == record.bytes
            {
                match stable_hash_file(&destination) {
                    Ok(hash) if hash == record.sha256 => return Ok(destination),
                    Ok(_) => {}
                    Err(error) => {
                        return Err(BackupError::RestoreTargetUnavailable(format!(
                            "current destination cannot be compared safely: {error}"
                        )));
                    }
                }
            }
            return Err(BackupError::RestoreTargetExists(vec![
                destination.display().to_string(),
            ]));
        }
        Err(error) if error.kind() == std::io::ErrorKind::NotFound => {}
        Err(error) => {
            return Err(BackupError::RestoreTargetUnavailable(format!(
                "current destination state is unavailable: {error}"
            )));
        }
    }
    let stored_path = file_copy_root(vault, backup_id).join(&record.file_name);
    let (stage_path, mut stage_file) = create_unique_restore_stage(&destination)?;
    let copied = (|| -> Result<(), BackupError> {
        let mut input = fs::File::open(&stored_path)?;
        let mut hash = 0xcbf29ce484222325u64;
        let mut buffer = [0u8; 64 * 1024];
        let mut total = 0u64;
        loop {
            let read = input.read(&mut buffer)?;
            if read == 0 {
                break;
            }
            update_stable_digest(&mut hash, &buffer[..read]);
            stage_file.write_all(&buffer[..read])?;
            total = total.saturating_add(read as u64);
        }
        if stable_digest_hex(hash) != record.sha256 || total != record.bytes {
            return Err(BackupError::InvalidManifest);
        }
        stage_file.sync_all()?;
        Ok(())
    })();
    if let Err(error) = copied {
        let _ = fs::remove_file(&stage_path);
        return Err(error);
    }
    // Still open here: that keeps the folder where it was checked.
    let persisted = persist_new_file_atomically(&stage_path, &destination);
    drop(stage_file);
    if let Err(error) = persisted {
        let _ = fs::remove_file(&stage_path);
        return Err(error);
    }
    Ok(destination)
}

pub fn purge_file_copy_backup(vault: &Path, backup_id: &str) -> Result<bool, BackupError> {
    validate_backup_id(backup_id)?;
    let root = file_copy_root(vault, backup_id);
    if !root.exists() {
        return Ok(false);
    }
    if !root.is_dir() {
        return Err(BackupError::MissingBackup);
    }
    fs::remove_dir_all(&root)?;
    Ok(true)
}

/// List verified file-copy backups (copy-only backups used when the original
/// file must survive mutation, e.g. row-level database cleanup). Corrupt or
/// tampered copies are reported separately, never silently trusted.
pub fn list_file_copy_backups(
    vault: &Path,
) -> Result<(Vec<FileCopyBackup>, Vec<String>), BackupError> {
    let root = vault.join("file-copies");
    let mut backups = Vec::new();
    let mut corrupt = Vec::new();
    if !root.exists() {
        return Ok((backups, corrupt));
    }
    for entry in fs::read_dir(&root)? {
        let entry = entry?;
        if !entry.file_type()?.is_dir() {
            continue;
        }
        let backup_id = entry.file_name().to_string_lossy().into_owned();
        match load_file_copy_manifest(vault, &backup_id) {
            Ok(record) => backups.push(record),
            Err(_) => corrupt.push(backup_id),
        }
    }
    backups.sort_by_key(|record| record.created_epoch_seconds);
    corrupt.sort();
    Ok((backups, corrupt))
}

/// List file-copy backup manifests without reading or hashing payloads.
/// Read-only catalog views use this; mutation paths still verify payloads.
pub fn list_file_copy_backups_unverified(
    vault: &Path,
) -> Result<(Vec<FileCopyBackup>, Vec<String>), BackupError> {
    let root = vault.join("file-copies");
    let mut backups = Vec::new();
    let mut corrupt = Vec::new();
    if !root.exists() {
        return Ok((backups, corrupt));
    }
    for entry in fs::read_dir(&root)? {
        let entry = entry?;
        if !entry.file_type()?.is_dir() {
            continue;
        }
        let backup_id = entry.file_name().to_string_lossy().into_owned();
        match load_file_copy_backup_manifest(vault, &backup_id) {
            Ok(record) => backups.push(record),
            Err(_) => corrupt.push(backup_id),
        }
    }
    backups.sort_by_key(|record| record.created_epoch_seconds);
    corrupt.sort();
    Ok((backups, corrupt))
}

pub fn list_file_backups(vault: &Path) -> Result<BackupCatalog, BackupError> {
    list_file_backups_impl(vault, true)
}

/// List backup manifests without hashing payloads. Verification is
/// potentially unbounded work for large vaults, so callers that only need a
/// catalog view (for example the desktop inventory load) use this and let
/// mutation paths re-verify on demand before they rely on a backup.
pub fn list_file_backups_unverified(vault: &Path) -> Result<BackupCatalog, BackupError> {
    list_file_backups_impl(vault, false)
}

fn list_file_backups_impl(vault: &Path, verify: bool) -> Result<BackupCatalog, BackupError> {
    let root = vault.join("backups");
    if !root.exists() {
        return Ok(BackupCatalog {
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
        let loaded = if verify {
            BackupManifest::load(vault, &backup_id).and_then(|manifest| {
                verify_backup_entries(
                    &backup_root(vault, &backup_id),
                    &manifest.entries,
                    !manifest.original_is_directory,
                )?;
                Ok(manifest)
            })
        } else {
            BackupManifest::load(vault, &backup_id)
        };
        match loaded {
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
    Ok(BackupCatalog {
        backups,
        corrupt_backup_ids,
    })
}

pub fn purge_file_backup(vault: &Path, backup_id: &str) -> Result<bool, BackupError> {
    validate_backup_id(backup_id)?;
    let root = backup_root(vault, backup_id);
    if !root.exists() {
        return Ok(false);
    }
    if !root.is_dir() {
        return Err(BackupError::MissingBackup);
    }
    fs::remove_dir_all(&root)?;
    Ok(true)
}

pub fn verify_backup(vault: &Path, backup_id: &str) -> Result<BackupManifest, BackupError> {
    validate_backup_id(backup_id)?;
    let manifest = BackupManifest::load(vault, backup_id)?;
    verify_backup_entries(
        &backup_root(vault, backup_id),
        &manifest.entries,
        !manifest.original_is_directory,
    )?;
    Ok(manifest)
}

pub fn validate_backup_id(backup_id: &str) -> Result<(), BackupError> {
    let valid = !backup_id.is_empty()
        && backup_id.len() <= 128
        && backup_id.bytes().all(|byte| {
            byte.is_ascii_lowercase() || byte.is_ascii_digit() || byte == b'-' || byte == b'_'
        });
    if valid {
        Ok(())
    } else {
        Err(BackupError::InvalidBackupId)
    }
}

pub fn validate_backup_vault_path(path: &Path) -> Result<(), BackupError> {
    let display = path.display().to_string();
    if display.is_empty()
        || display
            .chars()
            .any(|character| character.is_control() || character == '"')
    {
        return Err(BackupError::InvalidVaultPath(display));
    }
    if !path.is_absolute()
        || path.file_name().is_none()
        || path
            .components()
            .any(|component| matches!(component, Component::ParentDir))
    {
        return Err(BackupError::InvalidVaultPath(display));
    }
    Ok(())
}

fn backup_root(vault: &Path, backup_id: &str) -> PathBuf {
    vault.join("backups").join(backup_id)
}

fn measured_source_bytes(source: &Path) -> Result<u64, BackupError> {
    let metadata = fs::symlink_metadata(source)?;
    if is_reparse_point(&metadata) {
        return Err(BackupError::LinkNotSupported(source.display().to_string()));
    }
    if metadata.is_file() {
        return Ok(metadata.len());
    }
    let mut total = 0u64;
    for item in WalkDir::new(source).follow_links(false) {
        let item = item?;
        let metadata = fs::symlink_metadata(item.path())?;
        if is_reparse_point(&metadata) {
            return Err(BackupError::LinkNotSupported(
                item.path().display().to_string(),
            ));
        }
        if metadata.is_file() {
            total = total.saturating_add(metadata.len());
        }
    }
    Ok(total)
}

fn copy_directory_verified(
    source: &Path,
    destination: &Path,
    entries: &mut Vec<BackupEntry>,
    security_io: Option<&dyn SecurityMetadataIo>,
) -> Result<(), BackupError> {
    fs::create_dir_all(destination)?;
    for item in WalkDir::new(source).follow_links(false) {
        let item = item?;
        if item.path() == source {
            continue;
        }
        let metadata = fs::symlink_metadata(item.path())?;
        if is_reparse_point(&metadata) {
            return Err(BackupError::LinkNotSupported(
                item.path().display().to_string(),
            ));
        }
        let relative = relative_backup_path(source, item.path())?;
        if metadata.is_dir() {
            fs::create_dir_all(destination.join(&relative))?;
            entries.push(BackupEntry {
                security_descriptor_sddl: capture_security_descriptor(security_io, item.path())?,
                relative_path: relative,
                is_directory: true,
                size_bytes: 0,
                sha256: None,
                readonly: metadata.permissions().readonly(),
                timestamps: Some(BackupTimestamps::from_metadata(&metadata)),
            });
        } else if metadata.is_file() {
            copy_file_verified(
                item.path(),
                &destination.join(&relative),
                &relative,
                entries,
                security_io,
            )?;
        }
    }
    Ok(())
}

#[cfg(windows)]
fn reject_hard_linked_file(path: &Path) -> Result<(), BackupError> {
    use windows_sys::Win32::Foundation::{CloseHandle, INVALID_HANDLE_VALUE};
    use windows_sys::Win32::Storage::FileSystem::{
        BY_HANDLE_FILE_INFORMATION, CreateFileW, FILE_FLAG_BACKUP_SEMANTICS, FILE_SHARE_DELETE,
        FILE_SHARE_READ, FILE_SHARE_WRITE, GetFileInformationByHandle, OPEN_EXISTING,
    };
    let wide = win32_path_wide(path);
    // SAFETY: `wide` is null-terminated UTF-16. No access is requested; sharing
    // permits normal concurrent file use, and the returned handle is closed below.
    let handle = unsafe {
        CreateFileW(
            wide.as_ptr(),
            0,
            FILE_SHARE_READ | FILE_SHARE_WRITE | FILE_SHARE_DELETE,
            std::ptr::null(),
            OPEN_EXISTING,
            FILE_FLAG_BACKUP_SEMANTICS,
            std::ptr::null_mut(),
        )
    };
    if handle == INVALID_HANDLE_VALUE {
        return Err(std::io::Error::last_os_error().into());
    }
    let mut info = BY_HANDLE_FILE_INFORMATION::default();
    // SAFETY: `handle` is valid and `info` is writable for the duration of the call.
    let result = unsafe { GetFileInformationByHandle(handle, &mut info) };
    // SAFETY: `handle` is a valid file handle closed exactly once.
    unsafe {
        let _ = CloseHandle(handle);
    }
    if result == 0 {
        return Err(std::io::Error::last_os_error().into());
    }
    if info.nNumberOfLinks > 1 {
        return Err(BackupError::UnsupportedMetadata(format!(
            "{} has {} hard links; backup would not preserve link identity",
            path.display(),
            info.nNumberOfLinks
        )));
    }
    Ok(())
}

#[cfg(not(windows))]
fn reject_hard_linked_file(_path: &Path) -> Result<(), BackupError> {
    Ok(())
}

#[cfg(windows)]
fn reject_alternate_streams(path: &Path) -> Result<(), BackupError> {
    use windows_sys::Win32::Foundation::INVALID_HANDLE_VALUE;
    use windows_sys::Win32::Storage::FileSystem::{
        FindClose, FindFirstStreamW, FindNextStreamW, FindStreamInfoStandard,
        WIN32_FIND_STREAM_DATA,
    };
    let wide = win32_path_wide(path);
    let mut data = WIN32_FIND_STREAM_DATA::default();
    // SAFETY: `wide` is null-terminated UTF-16 and `data` is writable for the call.
    let handle = unsafe {
        FindFirstStreamW(
            wide.as_ptr(),
            FindStreamInfoStandard,
            std::ptr::from_mut(&mut data).cast(),
            0,
        )
    };
    if handle == INVALID_HANDLE_VALUE {
        return Err(std::io::Error::last_os_error().into());
    }
    let mut unsupported = None;
    loop {
        let end = data
            .cStreamName
            .iter()
            .position(|unit| *unit == 0)
            .unwrap_or(data.cStreamName.len());
        let name = String::from_utf16_lossy(&data.cStreamName[..end]);
        if name != "::$DATA" {
            unsupported = Some(format!(
                "{} has alternate stream {name}; backup would be incomplete",
                path.display()
            ));
            break;
        }
        // SAFETY: `handle` is a valid stream-search handle and `data` remains writable.
        if unsafe { FindNextStreamW(handle, std::ptr::from_mut(&mut data).cast()) } == 0 {
            break;
        }
    }
    // SAFETY: `handle` is a valid stream-search handle that is closed exactly once with the required FindClose API.
    unsafe {
        let _ = FindClose(handle);
    }
    if let Some(error) = unsupported {
        return Err(BackupError::UnsupportedMetadata(error));
    }
    Ok(())
}

#[cfg(not(windows))]
fn reject_alternate_streams(_path: &Path) -> Result<(), BackupError> {
    Ok(())
}

fn copy_file_verified(
    source: &Path,
    destination: &Path,
    relative: &str,
    entries: &mut Vec<BackupEntry>,
    security_io: Option<&dyn SecurityMetadataIo>,
) -> Result<(), BackupError> {
    reject_alternate_streams(source)?;
    reject_hard_linked_file(source)?;
    if let Some(parent) = destination.parent() {
        fs::create_dir_all(parent)?;
    }
    fs::copy(source, destination)?;
    let source_hash = hash_file(source)?;
    let copied_hash = hash_file(destination)?;
    if source_hash != copied_hash {
        return Err(BackupError::VerificationFailed {
            path: destination.display().to_string(),
        });
    }
    let metadata = fs::metadata(source)?;
    entries.push(BackupEntry {
        security_descriptor_sddl: capture_security_descriptor(security_io, source)?,
        relative_path: relative.into(),
        is_directory: false,
        size_bytes: metadata.len(),
        sha256: Some(source_hash),
        readonly: metadata.permissions().readonly(),
        timestamps: Some(BackupTimestamps::from_metadata(&metadata)),
    });
    if metadata.permissions().readonly() {
        let mut permissions = fs::metadata(destination)?.permissions();
        permissions.set_readonly(true);
        fs::set_permissions(destination, permissions)?;
    }
    Ok(())
}

fn verify_backup_entries(
    root: &Path,
    entries: &[BackupEntry],
    single_file: bool,
) -> Result<(), BackupError> {
    for entry in entries {
        verify_backup_entry(root, entry, single_file)?;
    }
    Ok(())
}

fn verify_backup_entry(
    root: &Path,
    entry: &BackupEntry,
    single_file: bool,
) -> Result<(), BackupError> {
    validate_relative_path(&entry.relative_path)?;
    if entry.is_directory {
        return Ok(());
    }
    if single_file {
        return verify_single_file_backup(root, entry);
    }
    let path = root.join("content").join(Path::new(&entry.relative_path));
    if fs::symlink_metadata(&path)?.file_type().is_symlink() {
        return Err(BackupError::LinkNotSupported(path.display().to_string()));
    }
    if Some(hash_file(&path)?) != entry.sha256 {
        return Err(BackupError::VerificationFailed {
            path: path.display().to_string(),
        });
    }
    Ok(())
}

fn verify_single_file_backup(root: &Path, entry: &BackupEntry) -> Result<(), BackupError> {
    let path = root.join("content");
    if fs::symlink_metadata(&path)?.file_type().is_symlink() {
        return Err(BackupError::LinkNotSupported(path.display().to_string()));
    }
    if Some(hash_file(&path)?) != entry.sha256 {
        return Err(BackupError::VerificationFailed {
            path: path.display().to_string(),
        });
    }
    Ok(())
}

fn hash_file(path: &Path) -> Result<String, BackupError> {
    hash_reader(fs::File::open(path)?)
}

fn hash_reader(mut file: impl Read) -> Result<String, BackupError> {
    let mut hasher = Sha256::new();
    let mut buffer = [0u8; 64 * 1024];
    loop {
        let read = file.read(&mut buffer)?;
        if read == 0 {
            break;
        }
        hasher.update(&buffer[..read]);
    }
    Ok(wcleaner_core::hex_lower(&hasher.finalize()))
}

fn validate_relative_path(path: &str) -> Result<(), BackupError> {
    let path = Path::new(path);
    if path.is_absolute()
        || path
            .components()
            .any(|component| !matches!(component, Component::Normal(_)))
    {
        return Err(BackupError::UnsafeBackupPath);
    }
    Ok(())
}

fn relative_backup_path(root: &Path, path: &Path) -> Result<String, BackupError> {
    let relative = path
        .strip_prefix(root)
        .map_err(|_| BackupError::UnsafeBackupPath)?
        .iter()
        .map(|part| part.to_string_lossy().into_owned())
        .collect::<Vec<_>>()
        .join("/");
    validate_relative_path(&relative)?;
    Ok(relative)
}

fn reject_overlapping_paths(source: &Path, vault: &Path) -> Result<(), BackupError> {
    let source = source.canonicalize()?;
    fs::create_dir_all(vault)?;
    let vault = vault.canonicalize()?;
    if source.starts_with(&vault) || vault.starts_with(&source) {
        return Err(BackupError::OverlappingVault);
    }
    Ok(())
}

#[derive(Clone, Debug, Eq, PartialEq, Serialize)]
pub struct SecureErasureReport {
    pub path: String,
    pub passes: u8,
    pub files_removed: usize,
    pub directories_removed: usize,
    pub bytes_overwritten: u64,
}

fn validate_erasure_passes(passes: u8) -> Result<(), BackupError> {
    if !(1..=7).contains(&passes) {
        return Err(BackupError::InvalidErasureTarget(
            "pass count must be between 1 and 7".into(),
        ));
    }
    Ok(())
}

#[cfg(not(windows))]
fn is_reparse_point(metadata: &fs::Metadata) -> bool {
    metadata.file_type().is_symlink()
}

#[cfg(windows)]
fn is_reparse_point(metadata: &fs::Metadata) -> bool {
    const FILE_ATTRIBUTE_REPARSE_POINT: u32 = 0x400;
    metadata.file_type().is_symlink()
        || std::os::windows::fs::MetadataExt::file_attributes(metadata)
            & FILE_ATTRIBUTE_REPARSE_POINT
            != 0
}

/// Overwriting a file destroys its contents under every name it has, and only
/// the reviewed name was approved.
fn reject_other_names(file: &fs::File, path: &Path) -> Result<(), BackupError> {
    if in_place::name_count(file)? > 1 {
        return Err(BackupError::InvalidErasureTarget(format!(
            "the same contents also exist under another name (hard link): {}",
            path.display()
        )));
    }
    Ok(())
}

fn secure_erasure_file_line(
    root: &Path,
    entry_path: &Path,
    metadata: &fs::Metadata,
) -> Result<String, BackupError> {
    reject_other_names(&fs::File::open(entry_path)?, entry_path)?;
    let relative = entry_path
        .strip_prefix(root)
        .unwrap_or(entry_path)
        .display()
        .to_string();
    Ok(format!(
        "file|{relative}|{}|{}",
        metadata.len(),
        hash_file(entry_path)?
    ))
}

#[derive(Clone, Debug, Eq, PartialEq, Serialize)]
pub struct SecureErasurePreview {
    pub path: String,
    pub passes: u8,
    pub allow_user_data: bool,
    pub files: usize,
    pub directories: usize,
    pub logical_bytes: u64,
    pub fingerprint: String,
}

pub fn inspect_secure_erasure_target(
    path: &Path,
    passes: u8,
    allow_user_data: bool,
) -> Result<SecureErasurePreview, BackupError> {
    validate_erasure_passes(passes)?;
    let metadata = fs::symlink_metadata(path)?;
    if is_reparse_point(&metadata) {
        return Err(BackupError::InvalidErasureTarget(format!(
            "link or reparse point: {}",
            path.display()
        )));
    }
    let mut fingerprint_lines = vec![format!(
        "root|{}|passes={passes}|user_data={allow_user_data}",
        path.display()
    )];
    let mut files = 0usize;
    let mut directories = 0usize;
    let mut logical_bytes = 0u64;
    if metadata.is_file() {
        files += 1;
        logical_bytes = logical_bytes.saturating_add(metadata.len());
        fingerprint_lines.push(secure_erasure_file_line(path, path, &metadata)?);
    } else if metadata.is_dir() {
        directories = 1;
        fingerprint_lines.push("directory|.".into());
        let mut entries = Vec::new();
        for entry in WalkDir::new(path).min_depth(1).follow_links(false) {
            let entry = entry?;
            let metadata = fs::symlink_metadata(entry.path())?;
            if is_reparse_point(&metadata) {
                return Err(BackupError::InvalidErasureTarget(format!(
                    "link or reparse point: {}",
                    entry.path().display()
                )));
            }
            if !metadata.is_file() && !metadata.is_dir() {
                return Err(BackupError::InvalidErasureTarget(
                    entry.path().display().to_string(),
                ));
            }
            entries.push((entry.path().to_path_buf(), metadata));
        }
        entries.sort_by(|left, right| left.0.cmp(&right.0));
        for (entry_path, metadata) in entries {
            let relative = entry_path
                .strip_prefix(path)
                .unwrap_or(&entry_path)
                .display()
                .to_string();
            if metadata.is_file() {
                files += 1;
                logical_bytes = logical_bytes.saturating_add(metadata.len());
                fingerprint_lines.push(secure_erasure_file_line(path, &entry_path, &metadata)?);
            } else {
                directories += 1;
                fingerprint_lines.push(format!("directory|{relative}"));
            }
        }
    } else {
        return Err(BackupError::InvalidErasureTarget(
            path.display().to_string(),
        ));
    }
    Ok(SecureErasurePreview {
        path: path.display().to_string(),
        passes,
        allow_user_data,
        files,
        directories,
        logical_bytes,
        fingerprint: wcleaner_core::approval_fingerprint(
            fingerprint_lines
                .join(
                    "
",
                )
                .as_bytes(),
        ),
    })
}

pub fn securely_delete_path(path: &Path, passes: u8) -> Result<SecureErasureReport, BackupError> {
    validate_erasure_passes(passes)?;
    let metadata = fs::symlink_metadata(path)?;
    if is_reparse_point(&metadata) {
        return Err(BackupError::InvalidErasureTarget(format!(
            "link or reparse point: {}",
            path.display()
        )));
    }
    if metadata.is_file() {
        let bytes = metadata.len();
        securely_delete_file(path, passes)?;
        return Ok(SecureErasureReport {
            path: path.display().to_string(),
            passes,
            files_removed: 1,
            directories_removed: 0,
            bytes_overwritten: bytes.saturating_mul(u64::from(passes)),
        });
    }
    if !metadata.is_dir() {
        return Err(BackupError::InvalidErasureTarget(
            path.display().to_string(),
        ));
    }

    let mut entries = Vec::new();
    for entry in WalkDir::new(path).min_depth(1).follow_links(false) {
        let entry = entry?;
        let metadata = fs::symlink_metadata(entry.path())?;
        if is_reparse_point(&metadata) {
            return Err(BackupError::InvalidErasureTarget(format!(
                "link or reparse point: {}",
                entry.path().display()
            )));
        }
        if !metadata.is_file() && !metadata.is_dir() {
            return Err(BackupError::InvalidErasureTarget(
                entry.path().display().to_string(),
            ));
        }
        entries.push((entry.depth(), entry.path().to_path_buf(), metadata));
    }
    entries.sort_by(|left, right| right.0.cmp(&left.0).then(left.1.cmp(&right.1)));

    let mut report = SecureErasureReport {
        path: path.display().to_string(),
        passes,
        files_removed: 0,
        directories_removed: 0,
        bytes_overwritten: 0,
    };
    for (_, entry_path, metadata) in entries {
        if metadata.is_file() {
            securely_delete_file(&entry_path, passes)?;
            report.files_removed += 1;
            report.bytes_overwritten = report
                .bytes_overwritten
                .saturating_add(metadata.len().saturating_mul(u64::from(passes)));
        } else {
            fs::remove_dir(&entry_path)?;
            report.directories_removed += 1;
        }
    }
    fs::remove_dir(path)?;
    report.directories_removed += 1;
    Ok(report)
}

pub fn securely_delete_file(path: &Path, passes: u8) -> Result<(), BackupError> {
    if !(1..=7).contains(&passes) {
        return Err(BackupError::InvalidErasureTarget(
            "pass count must be between 1 and 7".into(),
        ));
    }
    let metadata = fs::symlink_metadata(path)?;
    if !metadata.is_file() || metadata.file_type().is_symlink() {
        return Err(BackupError::InvalidErasureTarget(
            path.display().to_string(),
        ));
    }
    let mut options = fs::OpenOptions::new();
    #[cfg(not(windows))]
    options.write(true);
    #[cfg(windows)]
    {
        use std::os::windows::fs::OpenOptionsExt;
        use windows_sys::Win32::{
            Foundation::GENERIC_WRITE,
            Storage::FileSystem::{DELETE, FILE_FLAG_OPEN_REPARSE_POINT},
        };
        options
            .access_mode(GENERIC_WRITE | DELETE)
            .custom_flags(FILE_FLAG_OPEN_REPARSE_POINT);
    }
    let mut file = options.open(path)?;
    let metadata = file.metadata()?;
    if !metadata.is_file() || is_reparse_point(&metadata) {
        return Err(BackupError::InvalidErasureTarget(
            path.display().to_string(),
        ));
    }
    in_place::require_in_place(&file, path)?;
    reject_other_names(&file, path)?;
    let length = metadata.len();
    let block_size = 4 * 1024 * 1024usize;
    let mut block = vec![0u8; block_size];
    for pass in 0..passes {
        let pattern = match pass % 3 {
            0 => 0x00,
            1 => 0xff,
            _ => 0x5a,
        };
        block.fill(pattern);
        std::io::Seek::seek(&mut file, std::io::SeekFrom::Start(0))?;
        let mut remaining = length;
        while remaining > 0 {
            let amount = remaining.min(block.len() as u64) as usize;
            std::io::Write::write_all(&mut file, &block[..amount])?;
            remaining -= amount as u64;
        }
        file.sync_all()?;
    }
    file.set_len(0)?;
    file.sync_all()?;
    junk_delete::delete_open_file(file, path).map(drop)
}

#[cfg(test)]
mod tests {
    #[test]
    fn file_copy_backup_roundtrips_and_verify_detects_tampering() {
        let temp = tempfile::tempdir().unwrap();
        let vault = temp.path().join("vault");
        let source = temp.path().join("extensions.json");
        std::fs::write(&source, b"{\"addons\":[]}").unwrap();
        let target = wcleaner_core::CleanupTarget::File {
            path: source.display().to_string(),
        };
        let record = backup_file_copy(&source, &vault, "op-1", &target, 100).unwrap();
        assert!(record.bytes > 0);
        assert_eq!(
            read_file_copy_backup(&vault, &record.backup_id).unwrap(),
            b"{\"addons\":[]}"
        );
        // Existing newer bytes are never overwritten implicitly.
        std::fs::write(&source, b"corrupted").unwrap();
        let error = restore_file_copy_backup(&vault, &record.backup_id).unwrap_err();
        assert!(matches!(error, BackupError::RestoreTargetExists(_)));
        assert_eq!(std::fs::read(&source).unwrap(), b"corrupted");
        // Absent destination restores atomically.
        std::fs::remove_file(&source).unwrap();
        let restored = restore_file_copy_backup(&vault, &record.backup_id).unwrap();
        assert_eq!(std::fs::read(&restored).unwrap(), b"{\"addons\":[]}");
        // Identical existing bytes are accepted without rewriting.
        let restored_again = restore_file_copy_backup(&vault, &record.backup_id).unwrap();
        assert_eq!(restored_again, restored);
        // idempotent: second backup returns same id
        let again = backup_file_copy(&source, &vault, "op-1", &target, 200).unwrap();
        assert_eq!(again.backup_id, record.backup_id);
        // tamper detection: overwrite stored copy
        let stored = vault
            .join("file-copies")
            .join(&record.backup_id)
            .join(&record.file_name);
        std::fs::write(&stored, b"tampered").unwrap();
        assert!(restore_file_copy_backup(&vault, &record.backup_id).is_err());
    }

    #[test]
    fn file_copy_backup_streams_large_payloads_and_restores_atomically() {
        let temp = tempfile::tempdir().unwrap();
        let vault = temp.path().join("vault");
        let source = temp.path().join("large.bin");
        let payload = (0..(2 * 1024 * 1024))
            .map(|index| (index % 251) as u8)
            .collect::<Vec<_>>();
        std::fs::write(&source, &payload).unwrap();
        let target = wcleaner_core::CleanupTarget::File {
            path: source.display().to_string(),
        };
        let record = backup_file_copy(&source, &vault, "op-large", &target, 100).unwrap();
        assert_eq!(record.bytes, payload.len() as u64);
        assert_eq!(
            read_file_copy_backup(&vault, &record.backup_id).unwrap(),
            payload
        );
        let (listed, corrupt) = list_file_copy_backups(&vault).unwrap();
        assert_eq!(listed, vec![record.clone()]);
        assert!(corrupt.is_empty());

        // Conflict keeps existing bytes and leaves no staged file behind.
        std::fs::write(&source, b"newer-data").unwrap();
        assert!(matches!(
            restore_file_copy_backup(&vault, &record.backup_id),
            Err(BackupError::RestoreTargetExists(_))
        ));
        assert_eq!(std::fs::read(&source).unwrap(), b"newer-data");
        let staged_leftovers = std::fs::read_dir(temp.path())
            .unwrap()
            .filter_map(Result::ok)
            .filter(|entry| {
                entry
                    .file_name()
                    .to_string_lossy()
                    .contains(".wcleaner-restore-")
            })
            .count();
        assert_eq!(staged_leftovers, 0);

        // Tampered stored payload is reported as corrupt during listing.
        let stored = vault
            .join("file-copies")
            .join(&record.backup_id)
            .join(&record.file_name);
        std::fs::write(&stored, b"tampered").unwrap();
        let (listed, corrupt) = list_file_copy_backups(&vault).unwrap();
        assert!(listed.is_empty());
        assert_eq!(corrupt, vec![record.backup_id.clone()]);
    }

    use super::*;
    use wcleaner_core::CleanupTarget;

    struct AllowSpaceProbe;

    impl DiskSpaceProbe for AllowSpaceProbe {
        fn ensure_free_space(&self, _vault: &Path, _required_bytes: u64) -> Result<(), String> {
            Ok(())
        }
    }

    struct RecordingSecurityIo {
        applied: std::sync::Mutex<Vec<(String, String)>>,
    }

    impl SecurityMetadataIo for RecordingSecurityIo {
        fn capture_security_descriptor(&self, path: &Path) -> Result<String, String> {
            Ok(format!("D:(A;;FA;;;WD)::{}", path.display()))
        }

        fn apply_security_descriptor(&self, path: &Path, sddl: &str) -> Result<(), String> {
            self.applied
                .lock()
                .unwrap()
                .push((path.display().to_string(), sddl.into()));
            Ok(())
        }
    }

    fn target(path: &Path) -> CleanupTarget {
        CleanupTarget::File {
            path: path.display().to_string(),
        }
    }

    #[test]
    fn stale_file_backup_staging_is_preserved_and_retry_uses_fresh_sibling() {
        let temp = tempfile::tempdir().unwrap();
        let source_dir = temp.path().join("source");
        std::fs::create_dir_all(&source_dir).unwrap();
        std::fs::write(source_dir.join("data.txt"), b"payload").unwrap();
        let first_vault = temp.path().join("vault-one");
        let second_vault = temp.path().join("vault-two");
        let probe = AllowSpaceProbe;
        let target = CleanupTarget::Directory {
            path: source_dir.display().to_string(),
        };
        let first = backup_path(
            &source_dir,
            &first_vault,
            "op-staging",
            &target,
            100,
            &probe,
            None,
        )
        .unwrap();
        let stale = second_vault.join(format!(".staging-{}", first.backup_id));
        std::fs::create_dir_all(&stale).unwrap();
        std::fs::write(stale.join("operator-evidence.txt"), b"do not delete").unwrap();

        let second = backup_path(
            &source_dir,
            &second_vault,
            "op-staging",
            &target,
            200,
            &probe,
            None,
        )
        .unwrap();

        assert_eq!(second.backup_id, first.backup_id);
        assert_eq!(
            std::fs::read(stale.join("operator-evidence.txt")).unwrap(),
            b"do not delete"
        );
        assert!(
            second_vault
                .join("backups")
                .join(&first.backup_id)
                .join("manifest.json")
                .is_file()
        );
    }

    #[test]
    fn incomplete_file_copy_root_is_not_implicitly_deleted() {
        let temp = tempfile::tempdir().unwrap();
        let first_vault = temp.path().join("vault-one");
        let second_vault = temp.path().join("vault-two");
        let source = temp.path().join("extensions.json");
        std::fs::write(&source, b"{\"addons\":[]}").unwrap();
        let target = target(&source);
        let record = backup_file_copy(&source, &first_vault, "op-copy", &target, 100).unwrap();
        let corrupt_root = second_vault.join("file-copies").join(&record.backup_id);
        std::fs::create_dir_all(&corrupt_root).unwrap();
        std::fs::write(corrupt_root.join("operator-evidence.txt"), b"do not delete").unwrap();

        let error = backup_file_copy(&source, &second_vault, "op-copy", &target, 200).unwrap_err();

        assert!(matches!(error, BackupError::InvalidVaultPath(_)));
        assert_eq!(
            std::fs::read(corrupt_root.join("operator-evidence.txt")).unwrap(),
            b"do not delete"
        );
    }

    #[test]
    fn secure_erasure_fingerprint_tracks_content_type_and_passes() {
        let temp = tempfile::tempdir().unwrap();
        let file = temp.path().join("erase.txt");
        std::fs::write(&file, b"one").unwrap();
        let first = inspect_secure_erasure_target(&file, 1, false).unwrap();
        assert_eq!(first.files, 1);
        assert_eq!(first.logical_bytes, 3);
        assert_eq!(
            first.fingerprint,
            inspect_secure_erasure_target(&file, 1, false)
                .unwrap()
                .fingerprint
        );
        assert_ne!(
            first.fingerprint,
            inspect_secure_erasure_target(&file, 2, false)
                .unwrap()
                .fingerprint
        );
        std::fs::write(&file, b"two").unwrap();
        assert_ne!(
            first.fingerprint,
            inspect_secure_erasure_target(&file, 1, false)
                .unwrap()
                .fingerprint
        );
    }

    #[test]
    #[ignore = "irreversible erasure; run only in a resettable disposable fixture environment"]
    fn secure_erasure_removes_directory_contents_and_preserves_sibling() {
        let temp = tempfile::tempdir().unwrap();
        let selected = temp.path().join("selected");
        let nested = selected.join("nested");
        std::fs::create_dir_all(&nested).unwrap();
        std::fs::write(nested.join("erase.txt"), b"erase").unwrap();
        std::fs::write(temp.path().join("sibling.txt"), b"survives").unwrap();
        assert!(securely_delete_path(&selected, 0).is_err());
        assert!(selected.exists());
        let report = securely_delete_path(&selected, 1).unwrap();
        assert_eq!(report.files_removed, 1);
        assert_eq!(report.directories_removed, 2);
        assert!(!selected.exists());
        assert_eq!(
            std::fs::read(temp.path().join("sibling.txt")).unwrap(),
            b"survives"
        );
    }

    #[test]
    #[ignore = "irreversible erasure; run only in a resettable disposable fixture environment"]
    fn secure_erasure_removes_a_disposable_file_and_rejects_directories() {
        let temp = tempfile::tempdir().unwrap();
        let file = temp.path().join("erase-me.txt");
        fs::write(&file, "sensitive synthetic fixture").unwrap();
        securely_delete_file(&file, 3).unwrap();
        assert!(!file.exists());
        assert!(matches!(
            securely_delete_file(temp.path(), 1),
            Err(BackupError::InvalidErasureTarget(_))
        ));
    }

    #[test]
    fn secure_erasure_refuses_a_file_that_has_another_name() {
        let temp = tempfile::tempdir().unwrap();
        let file = temp.path().join("reviewed.txt");
        let other = temp.path().join("other name.txt");
        fs::write(&file, "synthetic").unwrap();
        fs::hard_link(&file, &other).unwrap();

        assert!(matches!(
            inspect_secure_erasure_target(&file, 1, false),
            Err(BackupError::InvalidErasureTarget(_))
        ));
        assert!(matches!(
            securely_delete_file(&file, 1),
            Err(BackupError::InvalidErasureTarget(_))
        ));
        assert_eq!(fs::read(&file).unwrap(), b"synthetic");
        assert_eq!(fs::read(&other).unwrap(), b"synthetic");
    }

    #[test]
    fn restore_never_writes_through_a_folder_that_became_a_link() {
        let temp = tempfile::tempdir().unwrap();
        let folder = temp.path().join("folder");
        let protected = temp.path().join("protected");
        let vault = temp.path().join("vault");
        fs::create_dir(&folder).unwrap();
        fs::create_dir(&protected).unwrap();
        let source = folder.join("tool.dll");
        fs::write(&source, b"payload").unwrap();
        let quarantined = quarantine_path(
            &source,
            &vault,
            "operation",
            &target(&source),
            1,
            &AllowSpaceProbe,
        )
        .unwrap();
        fs::write(&source, b"payload").unwrap();
        let copied = backup_file_copy(&source, &vault, "copy", &target(&source), 2).unwrap();
        fs::remove_file(&source).unwrap();
        fs::remove_dir(&folder).unwrap();
        in_place::tests::link_folder(&folder, &protected);

        assert!(matches!(
            restore_backup(&vault, &quarantined.backup_id, None),
            Err(BackupError::LinkNotSupported(_))
        ));
        assert!(restore_file_copy_backup(&vault, &copied.backup_id).is_err());
        assert_eq!(fs::read_dir(&protected).unwrap().count(), 0);
    }

    #[test]
    fn quarantine_manifest_records_and_restores_security_metadata() {
        let temp = tempfile::tempdir().unwrap();
        let source = temp.path().join("secured.txt");
        fs::write(&source, "sensitive").unwrap();
        let vault = temp.path().join("vault");
        let security_io = RecordingSecurityIo {
            applied: std::sync::Mutex::new(Vec::new()),
        };
        let manifest = quarantine_path_with_security(
            &source,
            &vault,
            "op-secure",
            &target(&source),
            10,
            &AllowSpaceProbe,
            Some(&security_io),
        )
        .unwrap();
        assert!(manifest.root_security_descriptor_sddl.is_some());
        assert_eq!(
            manifest.entries[0].security_descriptor_sddl,
            manifest.root_security_descriptor_sddl
        );
        restore_backup_with_security(&vault, &manifest.backup_id, None, Some(&security_io))
            .unwrap();
        let applied = security_io.applied.lock().unwrap();
        assert_eq!(applied.len(), 2);
        assert!(applied.iter().all(|(path, sddl)| {
            path == &source.display().to_string() && sddl.contains("D:(A;;FA;;;WD)")
        }));
    }

    #[test]
    fn junk_preflight_refuses_changed_leaf_and_preserves_directory_contents() {
        let temp = tempfile::tempdir().unwrap();
        let source = temp.path().join("file.tmp");
        let target = wcleaner_core::CleanupTarget::File {
            path: source.display().to_string(),
        };
        assert!(
            matches!(preflight_junk_file(&source), Err(BackupError::Io(e)) if e.kind() == std::io::ErrorKind::NotFound)
        );
        fs::write(&source, b"reviewed").unwrap();
        preflight_junk_file(&source).unwrap();
        assert_eq!(fs::read(&source).unwrap(), b"reviewed");
        fs::remove_file(&source).unwrap();
        fs::create_dir(&source).unwrap();
        fs::write(source.join("keep"), b"not reviewed").unwrap();
        assert!(preflight_junk_file(&source).is_err());
        let vault = temp.path().join("vault");
        let result = remove_recoverably(
            &source,
            &target,
            RecoverableRemovalContext {
                vault: &vault,
                operation_id: "op",
                now_epoch_seconds: 1,
                disk_space_probe: &AllowSpaceProbe,
                security_io: None,
                recycle_bin: None,
            },
        );
        assert!(matches!(result, Err(BackupError::ExpectedRegularFile)));
        assert!(!vault.exists());
        assert_eq!(fs::read(source.join("keep")).unwrap(), b"not reviewed");
    }

    #[cfg(windows)]
    #[test]
    fn exclusive_junk_probe_recognizes_busy_source_without_mutation() {
        use std::os::windows::fs::OpenOptionsExt;
        let temp = tempfile::tempdir().unwrap();
        let source = temp.path().join("busy.tmp");
        fs::write(&source, b"busy").unwrap();
        let handle = fs::OpenOptions::new()
            .read(true)
            .share_mode(0)
            .open(&source)
            .unwrap();
        assert!(
            matches!(preflight_junk_file(&source), Err(BackupError::Io(e)) if matches!(e.raw_os_error(), Some(32 | 33)))
        );
        drop(handle);
        preflight_junk_file(&source).unwrap();
        assert_eq!(fs::read(&source).unwrap(), b"busy");
    }

    #[cfg(windows)]
    #[test]
    fn shared_reader_that_permits_delete_is_not_misreported_as_locked() {
        use std::os::windows::fs::OpenOptionsExt;
        use windows_sys::Win32::Storage::FileSystem::{
            FILE_SHARE_DELETE, FILE_SHARE_READ, FILE_SHARE_WRITE,
        };
        let temp = tempfile::tempdir().unwrap();
        let source = temp.path().join("shared.tmp");
        fs::write(&source, b"shared content").unwrap();
        let held = fs::OpenOptions::new()
            .read(true)
            .share_mode(FILE_SHARE_READ | FILE_SHARE_WRITE | FILE_SHARE_DELETE)
            .open(&source)
            .unwrap();
        preflight_junk_file(&source).unwrap();
        let vault = temp.path().join("vault");
        let manifest = remove_recoverably(
            &source,
            &target(&source),
            RecoverableRemovalContext {
                vault: &vault,
                operation_id: "op-shared",
                now_epoch_seconds: 1,
                disk_space_probe: &AllowSpaceProbe,
                security_io: None,
                recycle_bin: None,
            },
        )
        .unwrap();
        let RecoverableRemoval::Vault { manifest: removed } = manifest else {
            panic!("expected a verified vault removal");
        };
        assert_eq!(removed.original_path, source.display().to_string());
        drop(held);
        assert!(!source.exists());
        restore_backup(&vault, &removed.backup_id, None).unwrap();
        assert_eq!(fs::read(&source).unwrap(), b"shared content");
    }

    #[cfg(windows)]
    #[test]
    fn reader_without_delete_sharing_is_classified_in_use_before_mutation() {
        use std::os::windows::fs::OpenOptionsExt;
        use windows_sys::Win32::Storage::FileSystem::{FILE_SHARE_READ, FILE_SHARE_WRITE};
        let temp = tempfile::tempdir().unwrap();
        let source = temp.path().join("reader.tmp");
        fs::write(&source, b"reader held").unwrap();
        let held = fs::OpenOptions::new()
            .read(true)
            .share_mode(FILE_SHARE_READ | FILE_SHARE_WRITE)
            .open(&source)
            .unwrap();
        assert!(
            matches!(preflight_junk_file(&source), Err(BackupError::Io(e)) if e.raw_os_error() == Some(32))
        );
        let vault = temp.path().join("vault");
        let result = remove_recoverably(
            &source,
            &target(&source),
            RecoverableRemovalContext {
                vault: &vault,
                operation_id: "op-reader",
                now_epoch_seconds: 1,
                disk_space_probe: &AllowSpaceProbe,
                security_io: None,
                recycle_bin: None,
            },
        );
        assert!(result.is_err());
        assert_eq!(fs::read(&source).unwrap(), b"reader held");
        drop(held);
    }

    #[test]
    fn file_round_trips_through_verified_quarantine() {
        let temp = tempfile::tempdir().unwrap();
        let source = temp.path().join("unicodé-file.txt");
        fs::write(&source, "important fixture").unwrap();
        let vault = temp.path().join("vault");
        let manifest = quarantine_path(
            &source,
            &vault,
            "op-1",
            &target(&source),
            10,
            &AllowSpaceProbe,
        )
        .unwrap();
        assert!(!source.exists());
        verify_backup(&vault, &manifest.backup_id).unwrap();
        restore_backup(&vault, &manifest.backup_id, None).unwrap();
        assert_eq!(fs::read_to_string(&source).unwrap(), "important fixture");
    }

    #[test]
    fn retry_uses_existing_backup_instead_of_overwriting_it() {
        let temp = tempfile::tempdir().unwrap();
        let source = temp.path().join("retry.txt");
        fs::write(&source, "original fixture").unwrap();
        let vault = temp.path().join("vault");
        let manifest = quarantine_path(
            &source,
            &vault,
            "op-retry",
            &target(&source),
            10,
            &AllowSpaceProbe,
        )
        .unwrap();
        restore_backup(&vault, &manifest.backup_id, None).unwrap();
        fs::write(&source, "partially mutated retry state").unwrap();
        let retried = quarantine_path(
            &source,
            &vault,
            "op-retry",
            &target(&source),
            11,
            &AllowSpaceProbe,
        );
        assert!(matches!(
            retried,
            Err(BackupError::SourceChangedSinceBackup(_))
        ));
        assert_eq!(
            fs::read_to_string(&source).unwrap(),
            "partially mutated retry state"
        );
        let existing = verify_backup(&vault, &manifest.backup_id).unwrap();
        assert_eq!(existing.created_epoch_seconds, 10);
        fs::remove_file(&source).unwrap();
        restore_backup(&vault, &manifest.backup_id, None).unwrap();
        assert_eq!(fs::read_to_string(&source).unwrap(), "original fixture");
    }

    #[test]
    fn backup_catalog_lists_verified_backups_and_purge_removes_only_requested_id() {
        let temp = tempfile::tempdir().unwrap();
        let source = temp.path().join("catalog.txt");
        fs::write(&source, "catalog").unwrap();
        let vault = temp.path().join("vault");
        let manifest = quarantine_path(
            &source,
            &vault,
            "op-catalog",
            &target(&source),
            10,
            &AllowSpaceProbe,
        )
        .unwrap();
        let catalog = list_file_backups(&vault).unwrap();
        assert_eq!(catalog.backups.len(), 1);
        assert!(catalog.corrupt_backup_ids.is_empty());
        assert!(!purge_file_backup(&vault, "missing-valid-id").unwrap());
        assert!(purge_file_backup(&vault, &manifest.backup_id).unwrap());
        assert!(list_file_backups(&vault).unwrap().backups.is_empty());
    }

    #[test]
    fn selective_restore_can_restore_subset_then_remainder() {
        let temp = tempfile::tempdir().unwrap();
        let source = temp.path().join("Fixture Dir");
        let nested = source.join("nested");
        fs::create_dir_all(&nested).unwrap();
        fs::write(source.join("one.txt"), "one").unwrap();
        fs::write(nested.join("two.txt"), "two").unwrap();
        let vault = temp.path().join("vault");
        let manifest = quarantine_path(
            &source,
            &vault,
            "op-selective",
            &target(&source),
            10,
            &AllowSpaceProbe,
        )
        .unwrap();

        restore_backup_selective_with_security(
            &vault,
            &manifest.backup_id,
            None,
            None,
            Some(&["one.txt".into()]),
            true,
        )
        .unwrap();
        assert_eq!(fs::read_to_string(source.join("one.txt")).unwrap(), "one");
        assert!(!nested.join("two.txt").exists());

        restore_backup_selective_with_security(
            &vault,
            &manifest.backup_id,
            None,
            None,
            Some(&["nested".into()]),
            true,
        )
        .unwrap();
        assert_eq!(fs::read_to_string(nested.join("two.txt")).unwrap(), "two");
    }

    #[test]
    fn selective_restore_rejects_unknown_paths_before_copying() {
        let temp = tempfile::tempdir().unwrap();
        let source = temp.path().join("Fixture Dir");
        fs::create_dir_all(&source).unwrap();
        fs::write(source.join("one.txt"), "one").unwrap();
        let vault = temp.path().join("vault");
        let manifest = quarantine_path(
            &source,
            &vault,
            "op-selective",
            &target(&source),
            10,
            &AllowSpaceProbe,
        )
        .unwrap();
        assert!(matches!(
            restore_backup_selective_with_security(
                &vault,
                &manifest.backup_id,
                None,
                None,
                Some(&["missing.txt".into()]),
                true,
            ),
            Err(BackupError::EmptySelection)
        ));
        assert!(!source.exists());
    }

    #[test]
    fn selective_restore_refuses_nested_conflicts_before_copying() {
        let temp = tempfile::tempdir().unwrap();
        let source = temp.path().join("Fixture Dir");
        fs::create_dir_all(&source).unwrap();
        fs::write(source.join("one.txt"), "one").unwrap();
        fs::write(source.join("two.txt"), "two").unwrap();
        let vault = temp.path().join("vault");
        let manifest = quarantine_path(
            &source,
            &vault,
            "op-selective-conflict",
            &target(&source),
            10,
            &AllowSpaceProbe,
        )
        .unwrap();

        fs::create_dir_all(&source).unwrap();
        fs::write(source.join("one.txt"), "newer-one").unwrap();
        fs::write(source.join("two.txt"), "newer-two").unwrap();
        let error = restore_backup_selective_with_security(
            &vault,
            &manifest.backup_id,
            None,
            None,
            Some(&["one.txt".into(), "two.txt".into()]),
            true,
        )
        .unwrap_err();
        let BackupError::RestoreTargetExists(conflicts) = error else {
            panic!("expected restore conflict list");
        };
        assert_eq!(conflicts.len(), 2);
        assert!(conflicts.iter().any(|path| path.ends_with("one.txt")));
        assert!(conflicts.iter().any(|path| path.ends_with("two.txt")));
        assert_eq!(
            fs::read_to_string(source.join("one.txt")).unwrap(),
            "newer-one"
        );
        assert_eq!(
            fs::read_to_string(source.join("two.txt")).unwrap(),
            "newer-two"
        );
    }

    #[test]
    fn restore_preview_reports_conflicts_without_copying() {
        let temp = tempfile::tempdir().unwrap();
        let source = temp.path().join("Fixture Dir");
        fs::create_dir_all(&source).unwrap();
        fs::write(source.join("one.txt"), "one").unwrap();
        fs::write(source.join("two.txt"), "two!!").unwrap();
        let vault = temp.path().join("vault");
        let manifest = quarantine_path(
            &source,
            &vault,
            "op-restore-preview",
            &target(&source),
            10,
            &AllowSpaceProbe,
        )
        .unwrap();
        fs::create_dir_all(&source).unwrap();
        fs::write(source.join("one.txt"), "newer").unwrap();
        let preview = preview_restore_backup(
            &vault,
            &manifest.backup_id,
            None,
            Some(&["one.txt".into(), "two.txt".into()]),
            true,
        )
        .unwrap();
        assert!(preview.read_only);
        assert!(!preview.root_conflict);
        assert_eq!(preview.selected_file_count, 2);
        assert_eq!(preview.selected_file_bytes, 8);
        assert_eq!(preview.conflicts.len(), 1);
        assert!(preview.conflicts[0].ends_with("one.txt"));
        assert_eq!(fs::read_to_string(source.join("one.txt")).unwrap(), "newer");
        assert!(!source.join("two.txt").exists());
    }

    #[cfg(windows)]
    #[test]
    fn quarantine_rejects_hard_linked_files_before_source_mutation() {
        let temp = tempfile::tempdir().unwrap();
        let source = temp.path().join("linked.txt");
        let sibling_link = temp.path().join("linked-sibling.txt");
        let vault = temp.path().join("vault");
        std::fs::write(&source, b"linked").unwrap();
        std::fs::hard_link(&source, &sibling_link).unwrap();
        let error = quarantine_path(
            &source,
            &vault,
            "operation",
            &target(&source),
            1,
            &AllowSpaceProbe,
        )
        .unwrap_err();
        assert!(matches!(error, BackupError::UnsupportedMetadata(_)));
        assert_eq!(std::fs::read(&source).unwrap(), b"linked");
        assert_eq!(std::fs::read(&sibling_link).unwrap(), b"linked");
    }

    #[cfg(windows)]
    #[test]
    fn quarantine_rejects_alternate_streams_before_source_mutation() {
        let temp = tempfile::tempdir().unwrap();
        let source = temp.path().join("stream.txt");
        let vault = temp.path().join("vault");
        std::fs::write(&source, b"primary").unwrap();
        let stream_path = format!("{}:secret", source.display());
        if std::fs::write(&stream_path, b"alternate").is_err() {
            return;
        }
        let error = quarantine_path(
            &source,
            &vault,
            "operation",
            &target(&source),
            1,
            &AllowSpaceProbe,
        )
        .unwrap_err();
        assert!(matches!(error, BackupError::UnsupportedMetadata(_)));
        assert_eq!(std::fs::read(&source).unwrap(), b"primary");
    }

    #[test]
    fn file_timestamps_round_trip_through_quarantine_restore() {
        let temp = tempfile::tempdir().unwrap();
        let source = temp.path().join("timestamps.txt");
        let vault = temp.path().join("vault");
        std::fs::write(&source, b"timestamps").unwrap();
        let modified = std::time::SystemTime::UNIX_EPOCH
            + std::time::Duration::new(1_600_000_123, 456_000_000);
        let accessed = std::time::SystemTime::UNIX_EPOCH
            + std::time::Duration::new(1_600_000_124, 457_000_000);
        std::fs::set_times(
            &source,
            std::fs::FileTimes::new()
                .set_accessed(accessed)
                .set_modified(modified),
        )
        .unwrap();
        #[cfg(windows)]
        let original_created = std::fs::metadata(&source).unwrap().created().unwrap();
        let manifest = quarantine_path(
            &source,
            &vault,
            "operation",
            &target(&source),
            1,
            &AllowSpaceProbe,
        )
        .unwrap();
        assert_eq!(manifest.entries.len(), 1);
        let captured = manifest.entries[0].timestamps.expect("timestamps captured");
        assert_eq!(captured.modified_unix_seconds, 1_600_000_123);
        assert!(captured.created_unix_seconds.is_some());
        restore_backup(&vault, &manifest.backup_id, None).unwrap();
        let restored_metadata = std::fs::metadata(&source).unwrap();
        let restored = restored_metadata.modified().unwrap();
        let delta = restored
            .duration_since(modified)
            .or_else(|_| modified.duration_since(restored))
            .unwrap();
        assert!(delta < std::time::Duration::from_millis(1));
        #[cfg(windows)]
        {
            let restored_created = restored_metadata.created().unwrap();
            let created_delta = restored_created
                .duration_since(original_created)
                .or_else(|_| original_created.duration_since(restored_created))
                .unwrap();
            assert!(created_delta < std::time::Duration::from_millis(1));
        }
    }

    #[cfg(windows)]
    #[test]
    fn locked_file_fails_quarantine_before_source_mutation() {
        use std::os::windows::ffi::OsStrExt;
        use windows_sys::Win32::Foundation::{CloseHandle, GENERIC_READ, INVALID_HANDLE_VALUE};
        use windows_sys::Win32::Storage::FileSystem::{
            CreateFileW, FILE_ATTRIBUTE_NORMAL, OPEN_EXISTING,
        };

        let temp = tempfile::tempdir().unwrap();
        let source = temp.path().join("locked.txt");
        std::fs::write(&source, b"locked-content").unwrap();
        let wide = source
            .as_os_str()
            .encode_wide()
            .chain(std::iter::once(0))
            .collect::<Vec<_>>();
        // SAFETY: `wide` is null-terminated UTF-16. The handle deliberately
        // uses no sharing to simulate a locked file and is closed exactly once.
        let handle = unsafe {
            CreateFileW(
                wide.as_ptr(),
                GENERIC_READ,
                0,
                std::ptr::null(),
                OPEN_EXISTING,
                FILE_ATTRIBUTE_NORMAL,
                std::ptr::null_mut(),
            )
        };
        assert_ne!(handle, INVALID_HANDLE_VALUE);
        let result = quarantine_path(
            &source,
            &temp.path().join("vault"),
            "op-locked",
            &target(&source),
            1,
            &AllowSpaceProbe,
        );
        // SAFETY: `handle` is valid and closed exactly once here.
        unsafe {
            let _ = CloseHandle(handle);
        }
        assert!(result.is_err(), "locked file unexpectedly quarantined");
        assert_eq!(std::fs::read(&source).unwrap(), b"locked-content");
    }

    #[test]
    fn directory_round_trips_nested_unicode_files() {
        let temp = tempfile::tempdir().unwrap();
        let source = temp.path().join("Fixture Dir");
        let nested = source.join("nested");
        fs::create_dir_all(&nested).unwrap();
        fs::write(nested.join("ー.txt"), "nested content").unwrap();
        let vault = temp.path().join("vault");
        let manifest = quarantine_path(
            &source,
            &vault,
            "op-1",
            &target(&source),
            10,
            &AllowSpaceProbe,
        )
        .unwrap();
        assert!(!source.exists());
        restore_backup(&vault, &manifest.backup_id, None).unwrap();
        assert_eq!(
            fs::read_to_string(nested.join("ー.txt")).unwrap(),
            "nested content"
        );
    }

    #[test]
    fn corrupt_backup_blocks_restoration() {
        let temp = tempfile::tempdir().unwrap();
        let source = temp.path().join("file.txt");
        fs::write(&source, "original").unwrap();
        let vault = temp.path().join("vault");
        let manifest = quarantine_path(
            &source,
            &vault,
            "op-1",
            &target(&source),
            10,
            &AllowSpaceProbe,
        )
        .unwrap();
        fs::write(
            backup_root(&vault, &manifest.backup_id).join("content"),
            "corrupt",
        )
        .unwrap();
        assert!(restore_backup(&vault, &manifest.backup_id, None).is_err());
        assert!(!source.exists());
    }

    #[test]
    fn restore_refuses_to_replace_existing_file() {
        let temp = tempfile::tempdir().unwrap();
        let source = temp.path().join("file.txt");
        fs::write(&source, "original").unwrap();
        let vault = temp.path().join("vault");
        let manifest = quarantine_path(
            &source,
            &vault,
            "op-1",
            &target(&source),
            10,
            &AllowSpaceProbe,
        )
        .unwrap();
        fs::write(&source, "newer").unwrap();
        assert!(matches!(
            restore_backup(&vault, &manifest.backup_id, None),
            Err(BackupError::RestoreTargetExists(_))
        ));
        assert_eq!(fs::read_to_string(&source).unwrap(), "newer");
    }

    #[test]
    fn vault_inside_source_is_rejected_before_copying() {
        let temp = tempfile::tempdir().unwrap();
        let source = temp.path().join("source");
        fs::create_dir_all(&source).unwrap();
        let vault = source.join("vault");
        assert!(matches!(
            quarantine_path(
                &source,
                &vault,
                "op-1",
                &target(&source),
                10,
                &AllowSpaceProbe
            ),
            Err(BackupError::OverlappingVault)
        ));
        assert!(source.exists());
    }

    #[test]
    fn quarantine_is_idempotent_when_source_is_already_removed() {
        let temp = tempfile::tempdir().unwrap();
        let source = temp.path().join("file.txt");
        fs::write(&source, "original").unwrap();
        let vault = temp.path().join("vault");
        let first = quarantine_path(
            &source,
            &vault,
            "op-1",
            &target(&source),
            10,
            &AllowSpaceProbe,
        )
        .unwrap();
        let second = quarantine_path(
            &source,
            &vault,
            "op-1",
            &target(&source),
            11,
            &AllowSpaceProbe,
        )
        .unwrap();
        assert_eq!(first.backup_id, second.backup_id);
    }

    struct DenySpaceProbe;

    impl DiskSpaceProbe for DenySpaceProbe {
        fn ensure_free_space(&self, _vault: &Path, _required_bytes: u64) -> Result<(), String> {
            Err("test disk full".into())
        }
    }

    #[test]
    fn traversal_backup_ids_are_rejected_before_vault_access() {
        let temp = tempfile::tempdir().unwrap();
        for backup_id in ["..", "../outside", "UPPER", "with/slash"] {
            assert!(matches!(
                verify_backup(temp.path(), backup_id),
                Err(BackupError::InvalidBackupId)
            ));
        }
    }

    #[test]
    fn low_disk_space_stops_before_copy_or_source_mutation() {
        let temp = tempfile::tempdir().unwrap();
        let source = temp.path().join("file.txt");
        fs::write(&source, "original").unwrap();
        let vault = temp.path().join("vault");
        assert!(matches!(
            quarantine_path(
                &source,
                &vault,
                "op-1",
                &target(&source),
                10,
                &DenySpaceProbe
            ),
            Err(BackupError::InsufficientSpace(_))
        ));
        assert_eq!(fs::read_to_string(&source).unwrap(), "original");
        assert!(!vault.join("backups").exists());
    }

    #[cfg(windows)]
    #[test]
    fn backup_vault_paths_are_absolute_leaf_paths_without_traversal_or_quotes() {
        validate_backup_vault_path(Path::new(r"C:\BackupVault")).unwrap();
        for path in [
            Path::new(r"C:"),
            Path::new(r"relative\vault"),
            Path::new(r"C:\vault\..\other"),
        ] {
            assert!(matches!(
                validate_backup_vault_path(path),
                Err(BackupError::InvalidVaultPath(_))
            ));
        }
        assert!(matches!(
            validate_backup_vault_path(Path::new(&format!(
                "C:{}bad\"quote",
                std::path::MAIN_SEPARATOR
            ))),
            Err(BackupError::InvalidVaultPath(_))
        ));
    }
}
