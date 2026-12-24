//! Proof that a path still leads where it says.
//!
//! The helper may run with admin rights while the folders on a path belong to
//! somebody without them. That person can swap a folder for a link between a
//! check and the change it was made for, and Windows would follow the link with
//! the helper's rights. So every change opens its target first and asks Windows
//! where the open file or folder really is. While it stays open, no folder
//! above it can be renamed.
use crate::{BackupError, is_reparse_point};
use std::{fs, io, path::Path};

/// Refuses a path with a link in any folder that exists, or at its end.
/// A part that does not exist yet is fine.
pub(crate) fn reject_links(path: &Path) -> Result<(), BackupError> {
    for part in path.ancestors().filter(|part| !part.as_os_str().is_empty()) {
        match fs::symlink_metadata(part) {
            Ok(metadata) if is_reparse_point(&metadata) => {
                return Err(BackupError::LinkNotSupported(part.display().to_string()));
            }
            Ok(_) => {}
            Err(error)
                if matches!(
                    error.kind(),
                    io::ErrorKind::NotFound | io::ErrorKind::NotADirectory
                ) => {}
            Err(error) => return Err(error.into()),
        }
    }
    Ok(())
}

/// Refuses an open file or folder that is not at `path` itself but somewhere
/// that a link led to.
pub(crate) fn require_in_place(file: &fs::File, path: &Path) -> Result<(), BackupError> {
    if is_in_place(file, path)? {
        Ok(())
    } else {
        Err(BackupError::LinkNotSupported(path.display().to_string()))
    }
}

/// Opens a folder so that neither it nor any folder above it can be renamed or
/// removed until the result is dropped.
pub(crate) fn pin_folder(path: &Path) -> Result<fs::File, BackupError> {
    reject_links(path)?;
    let folder = open_folder(path)?;
    if !folder.metadata()?.is_dir() {
        return Err(BackupError::UnsafeBackupPath);
    }
    require_in_place(&folder, path)?;
    Ok(folder)
}

/// Creates a file that did not exist, at `path` and nowhere else. While the
/// result is open, nobody can rename or remove the file.
pub(crate) fn create_new_file(path: &Path) -> Result<fs::File, BackupError> {
    let mut options = fs::OpenOptions::new();
    options.read(true).write(true).create_new(true);
    #[cfg(windows)]
    {
        use std::os::windows::fs::OpenOptionsExt;
        use windows_sys::Win32::Storage::FileSystem::{FILE_SHARE_READ, FILE_SHARE_WRITE};
        options.share_mode(FILE_SHARE_READ | FILE_SHARE_WRITE);
    }
    let file = options.open(path)?;
    require_in_place(&file, path)?;
    Ok(file)
}

#[cfg(windows)]
fn open_folder(path: &Path) -> io::Result<fs::File> {
    use std::os::windows::fs::OpenOptionsExt;
    use windows_sys::Win32::Storage::FileSystem::{
        FILE_FLAG_BACKUP_SEMANTICS, FILE_FLAG_OPEN_REPARSE_POINT, FILE_SHARE_READ, FILE_SHARE_WRITE,
    };
    fs::OpenOptions::new()
        .read(true)
        .share_mode(FILE_SHARE_READ | FILE_SHARE_WRITE)
        .custom_flags(FILE_FLAG_BACKUP_SEMANTICS | FILE_FLAG_OPEN_REPARSE_POINT)
        .open(path)
}

#[cfg(not(windows))]
fn open_folder(path: &Path) -> io::Result<fs::File> {
    fs::File::open(path)
}

#[cfg(windows)]
pub(crate) fn is_in_place(file: &fs::File, path: &Path) -> io::Result<bool> {
    use std::os::windows::{ffi::OsStrExt, io::AsRawHandle};
    use windows_sys::Win32::Storage::FileSystem::{
        FILE_NAME_NORMALIZED, GetDriveTypeW, GetFinalPathNameByHandleW, GetLongPathNameW,
        VOLUME_NAME_NONE,
    };
    // https://learn.microsoft.com/windows/win32/api/fileapi/nf-fileapi-getdrivetypew
    const DRIVE_REMOTE: u32 = 4;
    let given = path.to_string_lossy();
    let text = if given.starts_with(r"\\?\") {
        given
    } else {
        // Spells out what Windows does when it opens the path: "a\.\b" is
        // "a\b". A path with the prefix is taken as it is.
        std::path::absolute(path)?
            .to_string_lossy()
            .into_owned()
            .into()
    };
    let plain = text.strip_prefix(r"\\?\").unwrap_or(&text);
    if plain.as_bytes().get(1) != Some(&b':') {
        // A network folder. Its server resolves links, not this computer.
        return Ok(true);
    }
    let root = format!("{}\\\0", &plain[..2])
        .encode_utf16()
        .collect::<Vec<_>>();
    // SAFETY: `root` is null-terminated and outlives the call.
    if unsafe { GetDriveTypeW(root.as_ptr()) } == DRIVE_REMOTE {
        return Ok(true);
    }
    let handle = file.as_raw_handle();
    // Without the volume, because a RAM disk may have no name to report.
    let real = read_wide(|buffer, length| {
        // SAFETY: `file` owns a live handle and `buffer` has `length` units.
        unsafe {
            GetFinalPathNameByHandleW(
                handle,
                buffer,
                length,
                FILE_NAME_NORMALIZED | VOLUME_NAME_NONE,
            )
        }
    })?;
    // Only spells out short names such as "RUNNER~1". It does not follow links.
    let wide = Path::new(plain)
        .as_os_str()
        .encode_wide()
        .collect::<Vec<_>>();
    let wide = r"\\?\"
        .encode_utf16()
        .chain(wide.into_iter().map(|unit| {
            if unit == u16::from(b'/') {
                u16::from(b'\\')
            } else {
                unit
            }
        }))
        .chain([0])
        .collect::<Vec<_>>();
    let long = read_wide(|buffer, length| {
        // SAFETY: `wide` is null-terminated and `buffer` has `length` units.
        unsafe { GetLongPathNameW(wide.as_ptr(), buffer, length) }
    })
    .unwrap_or_else(|_| plain.to_owned());
    let long = long.strip_prefix(r"\\?\").unwrap_or(&long);
    let fold = |path: &str| {
        path.replace('/', "\\")
            .trim_end_matches('\\')
            .to_lowercase()
    };
    Ok(fold(&real) == fold(long.get(2..).unwrap_or_default()))
}

/// Calls a Windows function that fills a buffer and returns either the length
/// it wrote or, when the buffer is too small, the length it needs.
#[cfg(windows)]
fn read_wide(call: impl Fn(*mut u16, u32) -> u32) -> io::Result<String> {
    let mut buffer = vec![0u16; 1024];
    loop {
        let length = call(buffer.as_mut_ptr(), buffer.len() as u32) as usize;
        if length == 0 {
            return Err(io::Error::last_os_error());
        }
        if length < buffer.len() {
            return Ok(String::from_utf16_lossy(&buffer[..length]));
        }
        buffer.resize(length + 1, 0);
    }
}

#[cfg(unix)]
pub(crate) fn is_in_place(file: &fs::File, path: &Path) -> io::Result<bool> {
    use std::os::unix::fs::MetadataExt;
    let (opened, named) = (file.metadata()?, fs::symlink_metadata(path)?);
    Ok((opened.dev(), opened.ino()) == (named.dev(), named.ino()))
}

/// How many names the open file has. Changing its contents changes all of them.
#[cfg(windows)]
pub(crate) fn name_count(file: &fs::File) -> io::Result<u64> {
    use std::os::windows::io::AsRawHandle;
    use windows_sys::Win32::Storage::FileSystem::{
        BY_HANDLE_FILE_INFORMATION, GetFileInformationByHandle,
    };
    let mut info = BY_HANDLE_FILE_INFORMATION::default();
    // SAFETY: `file` owns a live handle and `info` is writable for the call.
    if unsafe { GetFileInformationByHandle(file.as_raw_handle(), &mut info) } == 0 {
        return Err(io::Error::last_os_error());
    }
    Ok(info.nNumberOfLinks.into())
}

#[cfg(unix)]
pub(crate) fn name_count(file: &fs::File) -> io::Result<u64> {
    use std::os::unix::fs::MetadataExt;
    Ok(file.metadata()?.nlink())
}

#[cfg(test)]
pub(crate) mod tests {
    use super::*;

    #[cfg(windows)]
    pub(crate) fn link_folder(link: &Path, target: &Path) {
        // A junction, because creating a symbolic link needs a privilege.
        let done = std::process::Command::new("cmd")
            .args(["/d", "/c", "mklink", "/J"])
            .args([link, target])
            .output()
            .unwrap();
        assert!(done.status.success(), "{done:?}");
    }

    #[cfg(unix)]
    pub(crate) fn link_folder(link: &Path, target: &Path) {
        std::os::unix::fs::symlink(target, link).unwrap();
    }

    #[test]
    fn a_file_reached_through_a_link_is_not_in_place() {
        let temp = tempfile::tempdir().unwrap();
        // Not canonicalized: on Windows this can hold a short name.
        let real = temp.path().join("Real Folder");
        let link = temp.path().join("link");
        fs::create_dir(&real).unwrap();
        fs::write(real.join("a.txt"), b"x").unwrap();
        link_folder(&link, &real);

        assert!(reject_links(&real.join("a.txt")).is_ok());
        assert!(reject_links(&real.join("missing").join("b.txt")).is_ok());
        assert!(matches!(
            reject_links(&link.join("a.txt")),
            Err(BackupError::LinkNotSupported(_))
        ));
        let file = fs::File::open(real.join("a.txt")).unwrap();
        assert!(is_in_place(&file, &real.join("a.txt")).unwrap());
        assert!(pin_folder(&real).is_ok());
        assert!(pin_folder(&link).is_err());
        #[cfg(windows)]
        {
            assert!(is_in_place(&file, &real.join("A.TXT")).unwrap());
            let dotted = format!(r"{}\.\Real Folder\.\a.txt", temp.path().display());
            assert!(is_in_place(&file, Path::new(&dotted)).unwrap());
            let through = fs::File::open(link.join("a.txt")).unwrap();
            assert!(!is_in_place(&through, &link.join("a.txt")).unwrap());
            assert!(create_new_file(&link.join("new.txt")).is_err());
        }
    }

    #[cfg(windows)]
    #[test]
    fn a_pinned_folder_and_the_folders_above_it_cannot_be_renamed() {
        let temp = tempfile::tempdir().unwrap();
        let outer = temp.path().join("outer");
        let inner = outer.join("inner");
        fs::create_dir_all(&inner).unwrap();
        let pin = pin_folder(&inner).unwrap();
        assert!(fs::rename(&inner, outer.join("moved")).is_err());
        assert!(fs::rename(&outer, temp.path().join("moved")).is_err());
        // What is inside can still change.
        fs::write(inner.join("a.txt"), b"x").unwrap();
        fs::remove_file(inner.join("a.txt")).unwrap();
        drop(pin);
        fs::rename(&outer, temp.path().join("moved")).unwrap();
    }
}
