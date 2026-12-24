//! Permanent deletion of one reviewed junk file. There is no backup and no
//! Recycle Bin copy, so every doubt leaves the file where it is.
use crate::{BackupError, is_reparse_point};
use serde_json::{Value, json};
use std::{fs, io, path::Path};
use wcleaner_core::{PrivilegedOperation, junk::Refusal};

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum JunkDeletion {
    /// The name is gone. `size_bytes` is 0 when another hard link still keeps
    /// the contents, because then no space was freed.
    Deleted {
        size_bytes: u64,
    },
    AlreadyAbsent,
}

#[derive(Debug)]
pub enum JunkDeleteError {
    /// Nothing was changed. The other reviewed files may still go ahead.
    Refused(Refusal),
    /// Unsafe or unknown. The operation must stop.
    Failed(BackupError),
}

impl From<io::Error> for JunkDeleteError {
    fn from(error: io::Error) -> Self {
        error
            .raw_os_error()
            .and_then(Refusal::from_os_error)
            .map_or_else(|| Self::Failed(error.into()), Self::Refused)
    }
}

/// Carries out one approved deletion and answers like the helper does.
pub fn respond(operation: &PrivilegedOperation) -> Value {
    let failed =
        |detail: String| json!({"status": "failed", "operation": operation, "detail": detail});
    let PrivilegedOperation::DeleteJunkFile {
        path,
        size_bytes,
        modified_unix_seconds,
        ..
    } = operation
    else {
        return failed("not a junk file deletion".into());
    };
    let result =
        match delete_reviewed_junk_file(Path::new(path), *size_bytes, *modified_unix_seconds) {
            Ok(JunkDeletion::Deleted { size_bytes }) => {
                json!({"status": "deleted", "path": path, "size_bytes": size_bytes})
            }
            Ok(JunkDeletion::AlreadyAbsent) => json!({"status": "already_absent", "path": path}),
            Err(JunkDeleteError::Refused(kind)) => {
                return wcleaner_core::junk::refuse(operation, kind)
                    .unwrap_or_else(|| failed("the file was left in place".into()));
            }
            Err(JunkDeleteError::Failed(error)) => {
                return failed(format!("The file could not be deleted: {error}"));
            }
        };
    json!({"status": "completed", "operation": operation, "result": {"junk_deletion": result}})
}

/// Deletes `path` only while it is still the reviewed regular file.
pub fn delete_reviewed_junk_file(
    path: &Path,
    size_bytes: u64,
    modified_unix_seconds: Option<u64>,
) -> Result<JunkDeletion, JunkDeleteError> {
    // A replaced name (a folder or a link) is refused here as unsafe.
    if let Err(error) = crate::preflight_junk_file(path) {
        return match error {
            BackupError::Io(error) => absent_or(error),
            error => Err(JunkDeleteError::Failed(error)),
        };
    }
    let file = match open_for_delete(path) {
        Ok(file) => file,
        Err(error) => return absent_or(error),
    };
    // Windows keeps every folder above an open file from being renamed. With
    // the handle held, a second look at the path proves that no folder was
    // swapped for a link between the first check and the open.
    if let Err(error) = crate::preflight_junk_file(path) {
        return Err(match error {
            BackupError::Io(error) => error.into(),
            error => JunkDeleteError::Failed(error),
        });
    }
    let metadata = file.metadata()?;
    if !metadata.is_file() || is_reparse_point(&metadata) {
        return Err(JunkDeleteError::Failed(BackupError::ExpectedRegularFile));
    }
    let modified = metadata.modified().ok().and_then(|time| {
        time.duration_since(std::time::UNIX_EPOCH)
            .ok()
            .map(|age| age.as_secs())
    });
    if metadata.len() != size_bytes || modified != modified_unix_seconds {
        return Err(JunkDeleteError::Refused(Refusal::Changed));
    }
    let shared = delete_open_file(file, path)?;
    Ok(JunkDeletion::Deleted {
        size_bytes: if shared { 0 } else { size_bytes },
    })
}

fn absent_or(error: io::Error) -> Result<JunkDeletion, JunkDeleteError> {
    if error.kind() == io::ErrorKind::NotFound {
        Ok(JunkDeletion::AlreadyAbsent)
    } else {
        Err(error.into())
    }
}

#[cfg(windows)]
fn open_for_delete(path: &Path) -> io::Result<fs::File> {
    use std::os::windows::fs::OpenOptionsExt;
    use windows_sys::Win32::Storage::FileSystem::{
        DELETE, FILE_FLAG_OPEN_REPARSE_POINT, FILE_READ_ATTRIBUTES, FILE_SHARE_DELETE,
        FILE_SHARE_READ, FILE_SHARE_WRITE,
    };
    fs::OpenOptions::new()
        .access_mode(DELETE | FILE_READ_ATTRIBUTES)
        // Sharing everything means that a refusal comes from another program
        // that forbids deletion, never from one that only reads the file.
        .share_mode(FILE_SHARE_READ | FILE_SHARE_WRITE | FILE_SHARE_DELETE)
        .custom_flags(FILE_FLAG_OPEN_REPARSE_POINT)
        .open(path)
}

/// Deletes the object behind the handle, not whatever the path names by now.
/// Returns whether other hard links keep its contents.
#[cfg(windows)]
fn delete_open_file(file: fs::File, path: &Path) -> Result<bool, JunkDeleteError> {
    use std::os::windows::io::AsRawHandle;
    use windows_sys::Win32::Storage::FileSystem::{
        BY_HANDLE_FILE_INFORMATION, FILE_DISPOSITION_FLAG_DELETE,
        FILE_DISPOSITION_FLAG_IGNORE_READONLY_ATTRIBUTE, FILE_DISPOSITION_FLAG_POSIX_SEMANTICS,
        FILE_DISPOSITION_INFO, FILE_DISPOSITION_INFO_EX, FileDispositionInfo,
        FileDispositionInfoEx, GetFileInformationByHandle, SetFileInformationByHandle,
    };
    let handle = file.as_raw_handle();
    let mut info = BY_HANDLE_FILE_INFORMATION::default();
    // SAFETY: `file` owns a live handle and `info` is writable for the call.
    if unsafe { GetFileInformationByHandle(handle, &mut info) } == 0 {
        return Err(io::Error::last_os_error().into());
    }
    let shared = info.nNumberOfLinks > 1;
    let posix = FILE_DISPOSITION_INFO_EX {
        Flags: FILE_DISPOSITION_FLAG_DELETE
            | FILE_DISPOSITION_FLAG_POSIX_SEMANTICS
            | FILE_DISPOSITION_FLAG_IGNORE_READONLY_ATTRIBUTE,
    };
    // SAFETY: `file` owns a live handle opened with DELETE access. The pointer
    // and length describe one initialized structure that outlives the call.
    let done = unsafe {
        SetFileInformationByHandle(
            handle,
            FileDispositionInfoEx,
            (&raw const posix).cast(),
            size_of::<FILE_DISPOSITION_INFO_EX>() as u32,
        )
    };
    if done != 0 {
        return Ok(shared);
    }
    let error = io::Error::last_os_error();
    // Volumes without that information class (FAT, exFAT) answer
    // ERROR_INVALID_FUNCTION, ERROR_NOT_SUPPORTED or ERROR_INVALID_PARAMETER.
    if !matches!(error.raw_os_error(), Some(1 | 50 | 87)) {
        return Err(error.into());
    }
    let classic = FILE_DISPOSITION_INFO { DeleteFile: true };
    // SAFETY: As above, with the structure of the older information class.
    let done = unsafe {
        SetFileInformationByHandle(
            handle,
            FileDispositionInfo,
            (&raw const classic).cast(),
            size_of::<FILE_DISPOSITION_INFO>() as u32,
        )
    };
    if done == 0 {
        return Err(io::Error::last_os_error().into());
    }
    drop(file);
    // The older class deletes when the last handle closes, so another program
    // can keep the name alive. Don't call that a deletion.
    match fs::symlink_metadata(path) {
        Err(error) if error.kind() == io::ErrorKind::NotFound => Ok(shared),
        _ => Err(JunkDeleteError::Failed(BackupError::Io(io::Error::other(
            "Windows deletes the file when the other program using it closes",
        )))),
    }
}

#[cfg(not(windows))]
fn open_for_delete(path: &Path) -> io::Result<fs::File> {
    fs::File::open(path)
}

#[cfg(not(windows))]
fn delete_open_file(file: fs::File, path: &Path) -> Result<bool, JunkDeleteError> {
    let shared = std::os::unix::fs::MetadataExt::nlink(&file.metadata()?) > 1;
    fs::remove_file(path)?;
    Ok(shared)
}

#[cfg(test)]
mod tests {
    use super::*;

    fn reviewed(path: &Path) -> (u64, Option<u64>) {
        let metadata = fs::symlink_metadata(path).unwrap();
        let time = metadata.modified().unwrap();
        (
            metadata.len(),
            time.duration_since(std::time::UNIX_EPOCH)
                .ok()
                .map(|age| age.as_secs()),
        )
    }

    #[test]
    fn deletes_only_the_reviewed_file_and_leaves_its_neighbours() {
        let temp = tempfile::tempdir().unwrap();
        let root = temp.path().canonicalize().unwrap();
        let junk = root.join("a.tmp");
        let neighbour = root.join("b.tmp");
        fs::write(&junk, b"junk").unwrap();
        fs::write(&neighbour, b"keep").unwrap();
        let (size, time) = reviewed(&junk);
        assert_eq!(
            delete_reviewed_junk_file(&junk, size, time).unwrap(),
            JunkDeletion::Deleted { size_bytes: 4 }
        );
        assert!(!junk.exists());
        assert_eq!(
            delete_reviewed_junk_file(&junk, size, time).unwrap(),
            JunkDeletion::AlreadyAbsent
        );
        assert_eq!(fs::read(&neighbour).unwrap(), b"keep");
    }

    #[test]
    fn a_file_that_changed_after_review_stays() {
        let temp = tempfile::tempdir().unwrap();
        let junk = temp.path().canonicalize().unwrap().join("a.tmp");
        fs::write(&junk, b"junk").unwrap();
        let (size, time) = reviewed(&junk);
        for (size, time) in [
            (size + 1, time),
            (size, time.map(|seconds| seconds - 60)),
            (size, None),
        ] {
            assert!(matches!(
                delete_reviewed_junk_file(&junk, size, time),
                Err(JunkDeleteError::Refused(Refusal::Changed))
            ));
        }
        assert_eq!(fs::read(&junk).unwrap(), b"junk");
    }

    #[test]
    fn a_folder_that_took_the_name_is_never_deleted() {
        let temp = tempfile::tempdir().unwrap();
        let junk = temp.path().canonicalize().unwrap().join("a.tmp");
        fs::create_dir(&junk).unwrap();
        fs::write(junk.join("keep"), b"not reviewed").unwrap();
        assert!(matches!(
            delete_reviewed_junk_file(&junk, 0, None),
            Err(JunkDeleteError::Failed(BackupError::ExpectedRegularFile))
        ));
        assert!(junk.join("keep").exists());
    }

    #[test]
    fn a_second_hard_link_keeps_the_contents_and_frees_nothing() {
        let temp = tempfile::tempdir().unwrap();
        let root = temp.path().canonicalize().unwrap();
        let junk = root.join("a.tmp");
        let other = root.join("other.bin");
        fs::write(&junk, b"junk").unwrap();
        fs::hard_link(&junk, &other).unwrap();
        let (size, time) = reviewed(&junk);
        assert_eq!(
            delete_reviewed_junk_file(&junk, size, time).unwrap(),
            JunkDeletion::Deleted { size_bytes: 0 }
        );
        assert_eq!(fs::read(&other).unwrap(), b"junk");
    }

    #[cfg(windows)]
    #[test]
    fn a_file_held_by_another_program_is_refused_untouched() {
        use std::os::windows::fs::OpenOptionsExt;
        let temp = tempfile::tempdir().unwrap();
        let junk = temp.path().join("a.tmp");
        fs::write(&junk, b"junk").unwrap();
        let (size, time) = reviewed(&junk);
        let held = fs::OpenOptions::new()
            .read(true)
            .share_mode(0)
            .open(&junk)
            .unwrap();
        assert!(matches!(
            delete_reviewed_junk_file(&junk, size, time),
            Err(JunkDeleteError::Refused(Refusal::InUse))
        ));
        drop(held);
        assert_eq!(fs::read(&junk).unwrap(), b"junk");
    }

    #[cfg(windows)]
    #[test]
    fn a_read_only_junk_file_is_deleted() {
        let temp = tempfile::tempdir().unwrap();
        let junk = temp.path().join("a.tmp");
        fs::write(&junk, b"junk").unwrap();
        let mut permissions = fs::metadata(&junk).unwrap().permissions();
        permissions.set_readonly(true);
        fs::set_permissions(&junk, permissions).unwrap();
        let (size, time) = reviewed(&junk);
        assert_eq!(
            delete_reviewed_junk_file(&junk, size, time).unwrap(),
            JunkDeletion::Deleted { size_bytes: 4 }
        );
        assert!(!junk.exists());
    }
}
