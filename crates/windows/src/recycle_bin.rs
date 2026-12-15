//! Shell Recycle Bin fallback for items the verified vault cannot preserve.
//!
//! The shell only recycles silently when the item fits the volume's Recycle
//! Bin; otherwise it may destroy it. Every condition under which that can
//! happen is checked before the shell is called, and the `$I` record the shell
//! writes is read back as evidence that the item was recycled.

use std::ffi::OsString;
use std::path::{Path, PathBuf};

use wcleaner_backup::{RecycleBinIo, RecycleBinReceipt};
use windows_sys::Win32::Foundation::{CloseHandle, INVALID_HANDLE_VALUE};
use windows_sys::Win32::Storage::FileSystem::{
    CreateFileW, DELETE, FILE_ATTRIBUTE_REPARSE_POINT, FILE_FLAG_BACKUP_SEMANTICS,
    FILE_FLAG_OPEN_REPARSE_POINT, FILE_SHARE_DELETE, FILE_SHARE_READ, FILE_SHARE_WRITE,
    GetDriveTypeW, GetLongPathNameW, GetVolumeNameForVolumeMountPointW, GetVolumePathNameW,
    OPEN_EXISTING,
};
use windows_sys::Win32::UI::Shell::{
    FO_DELETE, FOF_ALLOWUNDO, FOF_NO_UI, FOF_WANTNUKEWARNING, SHFILEOPSTRUCTW, SHFileOperationW,
    SHQUERYRBINFO, SHQueryRecycleBinW,
};

const DRIVE_FIXED: u32 = 3;
const SHELL_MAX_PATH: usize = 260;
const EXPLORER_POLICIES: &str = r"Software\Microsoft\Windows\CurrentVersion\Policies\Explorer";
const BIT_BUCKET_VOLUMES: &str =
    r"Software\Microsoft\Windows\CurrentVersion\Explorer\BitBucket\Volume";

pub struct WindowsRecycleBinIo;

impl RecycleBinIo for WindowsRecycleBinIo {
    fn recycle(&self, path: &Path) -> Result<RecycleBinReceipt, String> {
        let path = std::path::absolute(path).map_err(|error| error.to_string())?;
        let original = path
            .to_str()
            .ok_or("path is not valid Unicode; left in place")?
            .to_string();
        if original.starts_with(r"\\") {
            return Err(format!(
                "{original}: network and device paths are not recycled; left in place"
            ));
        }
        if original.encode_utf16().count() >= SHELL_MAX_PATH {
            return Err(format!(
                "{original}: path exceeds the shell's MAX_PATH limit; left in place"
            ));
        }
        let size_bytes = preflight_tree(&path)?;
        let long_original = long_path_name(&path).unwrap_or_else(|| original.clone());
        let volume_root = volume_root(&path)?;
        ensure_recycle_bin_accepts(&volume_root, size_bytes)?;
        let sid = crate::current_user_sid().ok_or("current user SID unavailable")?;
        let bin = volume_root.join("$Recycle.Bin").join(sid);
        let existing = info_record_names(&bin);

        let mut from = original.encode_utf16().collect::<Vec<u16>>();
        from.extend([0, 0]);
        let mut operation = SHFILEOPSTRUCTW {
            wFunc: FO_DELETE,
            pFrom: from.as_ptr(),
            fFlags: (FOF_ALLOWUNDO | FOF_NO_UI | FOF_WANTNUKEWARNING) as u16,
            ..Default::default()
        };
        // SAFETY: `from` is a double-null-terminated UTF-16 list holding one
        // absolute path and outlives the call; all other pointers are null.
        let status = unsafe { SHFileOperationW(&mut operation) };
        if status != 0 || operation.fAnyOperationsAborted != 0 {
            return Err(format!(
                "{original}: shell delete failed (code {status}, aborted {}); check the original path and Recycle Bin",
                operation.fAnyOperationsAborted != 0
            ));
        }
        find_receipt(&bin, &existing, &[&original, &long_original]).ok_or_else(|| {
            format!(
                "{original}: no Recycle Bin record found after shell delete; check the Recycle Bin before retrying"
            )
        })
    }
}

/// Sums file sizes, refusing redirected trees and items another process holds
/// open without delete sharing, so a directory is not left half-recycled.
fn preflight_tree(path: &Path) -> Result<u64, String> {
    use std::os::windows::fs::MetadataExt;
    let metadata = std::fs::symlink_metadata(path).map_err(|error| error.to_string())?;
    if metadata.file_attributes() & FILE_ATTRIBUTE_REPARSE_POINT != 0 {
        return Err(format!(
            "{}: links and junctions are not recycled",
            path.display()
        ));
    }
    ensure_deletable(path)?;
    if !metadata.is_dir() {
        return Ok(metadata.len());
    }
    let mut total = 0u64;
    for entry in std::fs::read_dir(path).map_err(|error| error.to_string())? {
        let entry = entry.map_err(|error| error.to_string())?;
        total = total.saturating_add(preflight_tree(&entry.path())?);
    }
    Ok(total)
}

fn ensure_deletable(path: &Path) -> Result<(), String> {
    let wide = wcleaner_backup::win32_path_wide(path);
    // SAFETY: `wide` is a null-terminated UTF-16 path that outlives the call;
    // a valid returned handle is owned here and closed exactly once.
    unsafe {
        let handle = CreateFileW(
            wide.as_ptr(),
            DELETE,
            FILE_SHARE_READ | FILE_SHARE_WRITE | FILE_SHARE_DELETE,
            std::ptr::null(),
            OPEN_EXISTING,
            FILE_FLAG_BACKUP_SEMANTICS | FILE_FLAG_OPEN_REPARSE_POINT,
            std::ptr::null_mut(),
        );
        if handle == INVALID_HANDLE_VALUE {
            return Err(format!(
                "{} is locked or not deletable: {}",
                path.display(),
                std::io::Error::last_os_error()
            ));
        }
        CloseHandle(handle);
    }
    Ok(())
}

fn volume_root(path: &Path) -> Result<PathBuf, String> {
    let wide = wcleaner_backup::win32_path_wide(path);
    let mut buffer = vec![0u16; 32_768];
    // SAFETY: input is null-terminated; the output buffer length is passed.
    let ok = unsafe { GetVolumePathNameW(wide.as_ptr(), buffer.as_mut_ptr(), buffer.len() as u32) };
    if ok == 0 {
        return Err(format!(
            "volume lookup failed: {}",
            std::io::Error::last_os_error()
        ));
    }
    let root =
        String::from_utf16_lossy(&buffer[..buffer.iter().position(|unit| *unit == 0).unwrap_or(0)]);
    let root = root.strip_prefix(r"\\?\").unwrap_or(&root).to_string();
    Ok(PathBuf::from(root))
}

fn ensure_recycle_bin_accepts(volume_root: &Path, size_bytes: u64) -> Result<(), String> {
    let root = wide_null(&volume_root.to_string_lossy());
    // SAFETY: `root` is a null-terminated UTF-16 volume root.
    if unsafe { GetDriveTypeW(root.as_ptr()) } != DRIVE_FIXED {
        return Err(format!(
            "{} is not a fixed local volume; the shell would delete permanently",
            volume_root.display()
        ));
    }
    let mut info = SHQUERYRBINFO {
        cbSize: std::mem::size_of::<SHQUERYRBINFO>() as u32,
        ..Default::default()
    };
    // SAFETY: `root` is null-terminated and `info` is a sized output struct.
    if unsafe { SHQueryRecycleBinW(root.as_ptr(), &mut info) } < 0 {
        return Err(format!(
            "{} has no usable Recycle Bin",
            volume_root.display()
        ));
    }
    let mut volume_name = vec![0u16; 64];
    // SAFETY: `root` ends with a backslash as required; buffer length passed.
    let ok = unsafe {
        GetVolumeNameForVolumeMountPointW(
            root.as_ptr(),
            volume_name.as_mut_ptr(),
            volume_name.len() as u32,
        )
    };
    if ok == 0 {
        return Err("volume GUID lookup failed".into());
    }
    let volume_name = String::from_utf16_lossy(
        &volume_name[..volume_name.iter().position(|unit| *unit == 0).unwrap_or(0)],
    );
    let guid = volume_name
        .find('{')
        .and_then(|start| {
            volume_name[start..]
                .find('}')
                .map(|end| &volume_name[start..=start + end])
        })
        .ok_or("volume GUID unavailable")?;
    for hive in [
        windows_registry::LOCAL_MACHINE,
        windows_registry::CURRENT_USER,
    ] {
        let disabled = hive
            .open(EXPLORER_POLICIES)
            .and_then(|key| key.get_u32("NoRecycleFiles"))
            .unwrap_or(0);
        if disabled != 0 {
            return Err("NoRecycleFiles policy makes the shell delete permanently".into());
        }
    }
    let policy = windows_registry::CURRENT_USER
        .open(format!(r"{BIT_BUCKET_VOLUMES}\{guid}"))
        .map_err(|_| "Recycle Bin policy for the volume is unavailable".to_string())?;
    if policy.get_u32("NukeOnDelete").unwrap_or(0) != 0 {
        return Err("Recycle Bin is set to delete files immediately".into());
    }
    let capacity_mib = policy
        .get_u32("MaxCapacity")
        .map_err(|_| "Recycle Bin capacity is unknown".to_string())?;
    let used_bytes = u64::try_from(info.i64Size).unwrap_or(u64::MAX);
    if size_bytes.saturating_add(used_bytes) >= u64::from(capacity_mib).saturating_mul(1024 * 1024)
    {
        return Err(format!(
            "item ({size_bytes} bytes) does not fit the free Recycle Bin space ({used_bytes} bytes used of {capacity_mib} MiB); recycling would evict older items"
        ));
    }
    Ok(())
}

/// Expands 8.3 short components (e.g. `RUNNER~1` from `%TEMP%`), because the
/// shell records the long form of the original path in the `$I` record.
fn long_path_name(path: &Path) -> Option<String> {
    let wide = wcleaner_backup::win32_path_wide(path);
    let mut buffer = vec![0u16; 32_768];
    // SAFETY: `wide` is null-terminated and `buffer` is writable for the
    // length passed; both outlive the call.
    let length =
        unsafe { GetLongPathNameW(wide.as_ptr(), buffer.as_mut_ptr(), buffer.len() as u32) }
            as usize;
    if length == 0 || length >= buffer.len() {
        return None;
    }
    let text = String::from_utf16(&buffer[..length]).ok()?;
    Some(text.strip_prefix(r"\\?\").unwrap_or(&text).to_string())
}

fn info_record_names(bin: &Path) -> std::collections::BTreeSet<OsString> {
    std::fs::read_dir(bin)
        .into_iter()
        .flatten()
        .flatten()
        .map(|entry| entry.file_name())
        .filter(|name| name.to_string_lossy().starts_with("$I"))
        .collect()
}

fn find_receipt(
    bin: &Path,
    existing: &std::collections::BTreeSet<OsString>,
    originals: &[&str],
) -> Option<RecycleBinReceipt> {
    let wanted = originals
        .iter()
        .map(|original| original.to_lowercase())
        .collect::<Vec<_>>();
    info_record_names(bin)
        .difference(existing)
        .find_map(|name| {
            let info_path = bin.join(name);
            let (size_bytes, recorded) = parse_info_record(&std::fs::read(&info_path).ok()?)?;
            if !wanted.contains(&recorded.to_lowercase()) {
                return None;
            }
            let recycled_path = bin.join(format!("$R{}", &name.to_string_lossy()[2..]));
            std::fs::symlink_metadata(&recycled_path).ok()?;
            Some(RecycleBinReceipt {
                original_path: recorded,
                recycled_path: recycled_path.display().to_string(),
                info_path: info_path.display().to_string(),
                size_bytes,
            })
        })
}

/// `$I` layout: version (1 or 2), size, deletion FILETIME, then the original
/// path as a fixed 260-unit field (v1) or a length-prefixed string (v2).
fn parse_info_record(bytes: &[u8]) -> Option<(u64, String)> {
    let u64_at = |offset: usize| -> Option<u64> {
        Some(u64::from_le_bytes(
            bytes.get(offset..offset + 8)?.try_into().ok()?,
        ))
    };
    let (start, units) = match u64_at(0)? {
        1 => (24, SHELL_MAX_PATH),
        2 => (
            28,
            u32::from_le_bytes(bytes.get(24..28)?.try_into().ok()?) as usize,
        ),
        _ => return None,
    };
    let path = bytes
        .get(start..start + units * 2)?
        .as_chunks::<2>()
        .0
        .iter()
        .map(|pair| u16::from_le_bytes(*pair))
        .take_while(|unit| *unit != 0)
        .collect::<Vec<u16>>();
    Some((u64_at(8)?, String::from_utf16(&path).ok()?))
}

fn wide_null(value: &str) -> Vec<u16> {
    value.encode_utf16().chain(std::iter::once(0)).collect()
}
