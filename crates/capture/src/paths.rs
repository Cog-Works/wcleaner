use std::collections::BTreeMap;
use std::sync::OnceLock;

/// Resolve short-name (8.3) and link components in the longest existing
/// ancestor of a local path for identity comparison. Capture events may
/// still reference files or roots deleted after capture, so a missing suffix
/// is appended without requiring it to exist.
pub fn canonicalize_path_for_identity(path: &std::path::Path) -> std::path::PathBuf {
    let mut missing = Vec::new();
    let mut cursor = path.to_path_buf();
    loop {
        if let Ok(mut canonical) = std::fs::canonicalize(&cursor) {
            for component in missing.iter().rev() {
                canonical.push(component);
            }
            return canonical;
        }
        let Some(component) = cursor.file_name().map(|name| name.to_os_string()) else {
            return path.to_path_buf();
        };
        missing.push(component);
        if !cursor.pop() {
            return path.to_path_buf();
        }
    }
}

pub fn normalize_path_identity(path: &str) -> String {
    let mut normalized = path.replace('/', "\\").to_ascii_lowercase();
    if let Some(rest) = normalized.strip_prefix("\\\\?\\") {
        normalized = rest.to_string();
    }
    if normalized.starts_with("\\device\\harddiskvolume") {
        for (device, drive) in volume_device_map() {
            let Some(rest) = normalized.strip_prefix(device) else {
                continue;
            };
            if rest.is_empty() || rest.starts_with('\\') {
                normalized = format!("{drive}{rest}");
                break;
            }
        }
    }
    normalized.trim_matches('\\').to_string()
}

pub fn relative_path_identity(path: &str, root_identity: &str) -> Option<String> {
    let normalized = normalize_path_identity(path);
    if normalized == root_identity {
        return Some(String::new());
    }
    normalized
        .strip_prefix(root_identity)
        .and_then(|rest| rest.strip_prefix('\\'))
        .map(str::to_string)
}

pub fn registry_path_identity(path: &str) -> String {
    let mut identity = path.trim().replace('/', "\\").to_lowercase();
    while identity.contains("\\\\") {
        identity = identity.replace("\\\\", "\\");
    }
    identity = identity.trim_end_matches('\\').to_string();
    for (prefix, replacement) in [
        ("\\registry\\machine\\", "hklm\\"),
        ("\\registry\\machine", "hklm"),
        ("\\registry\\user\\", "hkusers\\"),
        ("\\registry\\user", "hkusers"),
        ("hkey_local_machine\\", "hklm\\"),
        ("hkey_local_machine", "hklm"),
        ("hkey_users\\", "hkusers\\"),
        ("hkey_users", "hkusers"),
    ] {
        if identity == replacement {
            return replacement.trim_end_matches('\\').to_string();
        }
        if let Some(rest) = identity.strip_prefix(prefix) {
            return format!("{}{}", replacement, rest);
        }
    }
    identity
}

pub fn strip_registry_root(path_identity: &str, root_identity: &str) -> Option<String> {
    if path_identity == root_identity {
        return Some(String::new());
    }
    path_identity
        .strip_prefix(root_identity)
        .and_then(|rest| rest.strip_prefix('\\'))
        .map(str::to_string)
}

fn volume_device_map() -> &'static BTreeMap<String, String> {
    static MAP: OnceLock<BTreeMap<String, String>> = OnceLock::new();
    MAP.get_or_init(build_volume_device_map)
}

#[cfg(windows)]
fn build_volume_device_map() -> BTreeMap<String, String> {
    use windows_sys::Win32::Storage::FileSystem::{GetLogicalDrives, QueryDosDeviceW};

    let mut result = BTreeMap::new();
    // SAFETY: GetLogicalDrives has no pointer inputs and returns a bit mask.
    let drives = unsafe { GetLogicalDrives() };
    for index in 0..26u32 {
        if drives & (1 << index) == 0 {
            continue;
        }
        let letter = (b'A' + index as u8) as char;
        let drive = format!("{letter}:");
        let drive_wide = drive.encode_utf16().chain(Some(0)).collect::<Vec<u16>>();
        let mut target = vec![0u16; 1024];
        // SAFETY: `drive_wide` is a valid null-terminated input string and
        // `target` is a valid writable buffer for the supplied element count.
        let length = unsafe { QueryDosDeviceW(drive_wide.as_ptr(), target.as_mut_ptr(), 1024) };
        if length == 0 || length as usize > target.len() {
            continue;
        }
        let raw = &target[..length as usize];
        let end = raw.iter().position(|unit| *unit == 0).unwrap_or(raw.len());
        let device = String::from_utf16_lossy(&raw[..end])
            .trim_end_matches('\\')
            .to_ascii_lowercase();
        if !device.is_empty() {
            result.insert(device, format!("{}:", letter.to_ascii_lowercase()));
        }
    }
    result
}

#[cfg(not(windows))]
fn build_volume_device_map() -> BTreeMap<String, String> {
    BTreeMap::new()
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn relative_path_identity_requires_path_boundary() {
        assert_eq!(
            relative_path_identity(r"C:\Fixture\app.exe", r"c:\fixture").as_deref(),
            Some("app.exe")
        );
        assert_eq!(
            relative_path_identity(r"C:\Fixture2\app.exe", r"c:\fixture"),
            None
        );
    }

    #[test]
    fn registry_identity_normalizes_hives() {
        assert_eq!(
            registry_path_identity(r"\Registry\Machine\Software\Fixture"),
            r"hklm\software\fixture"
        );
    }
}
