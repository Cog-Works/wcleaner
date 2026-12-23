use std::collections::BTreeMap;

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

/// Normalize a captured file path for identity comparison. Unlike scope-root
/// canonicalization this expands 8.3 short names without resolving the final
/// path through symbolic links: capture records must identify the namespace
/// path that was mutated, not a symlink target the capture did not mutate.
pub fn canonical_file_identity(path: &str) -> String {
    let volume_map = snapshot_volume_device_map();
    canonical_file_identity_with_volume_map(path, &volume_map)
}

pub fn canonical_file_identity_with_volume_map(
    path: &str,
    volume_map: &BTreeMap<String, String>,
) -> String {
    let normalized = normalize_path_identity_with_volume_map(path, volume_map);
    long_path_for_identity(&normalized, volume_map)
}

fn long_path_for_identity(path: &str, volume_map: &BTreeMap<String, String>) -> String {
    let mut missing = Vec::new();
    let mut cursor = std::path::PathBuf::from(path);
    loop {
        if let Some(mut long) = get_long_path(&cursor) {
            for component in missing.iter().rev() {
                long.push(component);
            }
            return normalize_path_identity_with_volume_map(
                &long.display().to_string(),
                volume_map,
            );
        }
        let Some(component) = cursor.file_name().map(|name| name.to_os_string()) else {
            return normalize_path_identity_with_volume_map(path, volume_map);
        };
        missing.push(component);
        if !cursor.pop() {
            return normalize_path_identity_with_volume_map(path, volume_map);
        }
    }
}

#[cfg(windows)]
fn get_long_path(path: &std::path::Path) -> Option<std::path::PathBuf> {
    use std::os::windows::ffi::{OsStrExt, OsStringExt};

    use windows_sys::Win32::Storage::FileSystem::GetLongPathNameW;

    let input = path
        .as_os_str()
        .encode_wide()
        .chain(Some(0))
        .collect::<Vec<u16>>();
    // Start with a small stack buffer and grow only for genuinely long paths
    // instead of zeroing 64 KiB on every file event.
    let mut buffer = [0u16; 1024];
    // SAFETY: both strings are valid null-terminated UTF-16 buffers for the
    // duration of the call, and `buffer` has the supplied element capacity.
    let length =
        unsafe { GetLongPathNameW(input.as_ptr(), buffer.as_mut_ptr(), buffer.len() as u32) };
    if length == 0 {
        return None;
    }
    if (length as usize) < buffer.len() {
        return Some(std::path::PathBuf::from(std::ffi::OsString::from_wide(
            &buffer[..length as usize],
        )));
    }
    let mut grown = vec![0u16; length as usize + 1];
    // SAFETY: both strings are valid null-terminated UTF-16 buffers for the
    // duration of the call, and `grown` has the supplied element capacity.
    let length =
        unsafe { GetLongPathNameW(input.as_ptr(), grown.as_mut_ptr(), grown.len() as u32) };
    if length == 0 || length as usize >= grown.len() {
        return None;
    }
    Some(std::path::PathBuf::from(std::ffi::OsString::from_wide(
        &grown[..length as usize],
    )))
}

#[cfg(not(windows))]
fn get_long_path(path: &std::path::Path) -> Option<std::path::PathBuf> {
    path.exists().then(|| path.to_path_buf())
}

pub fn normalize_path_identity(path: &str) -> String {
    let volume_map = snapshot_volume_device_map();
    normalize_path_identity_with_volume_map(path, &volume_map)
}

pub fn normalize_path_identity_with_volume_map(
    path: &str,
    volume_map: &BTreeMap<String, String>,
) -> String {
    let trimmed = path.trim();
    let mut normalized = String::with_capacity(trimmed.len());
    for character in trimmed.chars() {
        if character == '/' {
            normalized.push('\\');
        } else {
            normalized.push(character.to_ascii_lowercase());
        }
    }
    if let Some(rest) = normalized.strip_prefix("\\\\?\\unc\\") {
        // Extended UNC identity keeps its namespace-leading double backslash.
        // Kernel FileIO events expose the same namespace below \Device\Mup
        // (or the redirector device), so both forms must compare equal.
        normalized = format!("\\\\{rest}");
    } else if let Some(rest) = normalized.strip_prefix("\\\\?\\") {
        normalized = rest.to_string();
    }
    for network_device in ["\\device\\mup\\", "\\device\\lanmanredirector\\"] {
        if let Some(rest) = normalized.strip_prefix(network_device) {
            // Mapped network drives interpose redirector/session components
            // such as `;LanmanRedirector\;Z:0000...` before the real server
            // and share. Those components are connection mechanics, not file
            // namespace identity; strip only leading semicolon components.
            let mut components = rest
                .split('\\')
                .filter(|component| !component.is_empty())
                .peekable();
            while components
                .peek()
                .is_some_and(|component| component.starts_with(';'))
            {
                components.next();
            }
            let unc_tail = components.collect::<Vec<_>>().join("\\");
            if !unc_tail.is_empty() {
                normalized = format!("\\\\{unc_tail}");
            }
            break;
        }
    }
    if normalized.starts_with("\\\\") {
        return format!(
            "\\\\{}",
            normalized.trim_start_matches('\\').trim_end_matches('\\')
        );
    }
    if normalized.starts_with("\\device\\harddiskvolume") {
        for (device, drive) in volume_map {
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
    let volume_map = snapshot_volume_device_map();
    relative_path_identity_with_volume_map(path, root_identity, &volume_map)
}

pub fn relative_path_identity_with_volume_map(
    path: &str,
    root_identity: &str,
    volume_map: &BTreeMap<String, String>,
) -> Option<String> {
    let normalized = normalize_path_identity_with_volume_map(path, volume_map);
    relative_path_identity_pre_normalized(&normalized, root_identity)
}

/// Relative identity for a path that has already been normalized with
/// [`normalize_path_identity_with_volume_map`].
pub fn relative_path_identity_pre_normalized(
    normalized: &str,
    root_identity: &str,
) -> Option<String> {
    if normalized == root_identity {
        return Some(String::new());
    }
    normalized
        .strip_prefix(root_identity)
        .and_then(|rest| rest.strip_prefix('\\'))
        .map(str::to_string)
}

/// Normalize an operator-facing registry scope/exclusion root. Kernel events
/// identify the current-user hive as `HKEY_USERS\<sid>`, so `HKCU` and
/// `HKEY_CURRENT_USER` aliases are expanded through the process token before
/// identity comparison. If the SID cannot be resolved the alias remains
/// unmatched rather than guessing.
pub fn registry_scope_identity(path: &str) -> String {
    let portable = path.trim().replace('/', "\\").to_lowercase();
    for alias in ["hkcu", "hkey_current_user"] {
        if portable == alias {
            if let Some(sid) = current_user_sid() {
                return registry_path_identity(&format!("hkusers\\{sid}"));
            }
            break;
        }
        if let Some(rest) = portable.strip_prefix(&format!("{alias}\\")) {
            if let Some(sid) = current_user_sid() {
                return registry_path_identity(&format!("hkusers\\{sid}\\{rest}"));
            }
            break;
        }
    }
    registry_path_identity(path)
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
        ("hku\\", "hkusers\\"),
        ("hku", "hkusers"),
    ] {
        if identity == replacement {
            return replacement.trim_end_matches('\\').to_string();
        }
        if prefix.ends_with('\\')
            && let Some(rest) = identity.strip_prefix(prefix)
        {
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

#[cfg(windows)]
fn current_user_sid() -> Option<String> {
    use std::ptr::null_mut;

    use windows_sys::Win32::Foundation::{CloseHandle, HANDLE, LocalFree};
    use windows_sys::Win32::Security::Authorization::ConvertSidToStringSidW;
    use windows_sys::Win32::Security::{GetTokenInformation, TOKEN_QUERY, TOKEN_USER, TokenUser};
    use windows_sys::Win32::System::Threading::{GetCurrentProcess, OpenProcessToken};

    unsafe {
        // SAFETY: the token handle is opened, queried, and closed in this
        // scope. The information buffer is sized by the first expected-failure
        // query before being interpreted as TOKEN_USER.
        let mut token = HANDLE::default();
        if OpenProcessToken(GetCurrentProcess(), TOKEN_QUERY, &mut token) == 0 {
            return None;
        }
        let mut needed = 0u32;
        let _ = GetTokenInformation(token, TokenUser, null_mut(), 0, &mut needed);
        if needed == 0 {
            let _ = CloseHandle(token);
            return None;
        }
        let mut buffer = vec![0u8; needed as usize];
        let query_result = GetTokenInformation(
            token,
            TokenUser,
            buffer.as_mut_ptr().cast(),
            needed,
            &mut needed,
        );
        let _ = CloseHandle(token);
        if query_result == 0 {
            return None;
        }
        let token_user = &*buffer.as_ptr().cast::<TOKEN_USER>();
        let mut string_sid = null_mut();
        if ConvertSidToStringSidW(token_user.User.Sid, &mut string_sid) == 0 || string_sid.is_null()
        {
            return None;
        }
        // SAFETY: ConvertSidToStringSidW returned a valid null-terminated
        // LocalAlloc buffer. It is read only up to its terminator and freed
        // exactly once after the owned string is produced.
        let mut length = 0usize;
        while *string_sid.add(length) != 0 {
            length += 1;
        }
        let result = String::from_utf16_lossy(std::slice::from_raw_parts(string_sid, length));
        let _ = LocalFree(string_sid.cast());
        Some(result)
    }
}

#[cfg(not(windows))]
fn current_user_sid() -> Option<String> {
    None
}

/// Capture the current kernel-device-to-namespace mount mapping. Callers that
/// correlate a trace must pass the snapshot recorded with that trace rather
/// than re-reading this at parse time: a volume may be detached or remounted
/// before conversion.
pub fn snapshot_volume_device_map() -> BTreeMap<String, String> {
    build_volume_device_map()
}

#[cfg(windows)]
fn build_volume_device_map() -> BTreeMap<String, String> {
    use windows_sys::Win32::Foundation::INVALID_HANDLE_VALUE;
    use windows_sys::Win32::Storage::FileSystem::{
        FindFirstVolumeW, FindNextVolumeW, FindVolumeClose, GetLogicalDrives,
        GetVolumePathNamesForVolumeNameW, QueryDosDeviceW,
    };

    fn query_dos_device(name: &str) -> Option<String> {
        let name_wide = name.encode_utf16().chain(Some(0)).collect::<Vec<u16>>();
        let mut target = vec![0u16; 1024];
        // SAFETY: `name_wide` is a valid null-terminated input string and
        // `target` is a valid writable buffer for the supplied element count.
        let length = unsafe { QueryDosDeviceW(name_wide.as_ptr(), target.as_mut_ptr(), 1024) };
        if length == 0 || length as usize > target.len() {
            return None;
        }
        let raw = &target[..length as usize];
        let end = raw.iter().position(|unit| *unit == 0).unwrap_or(raw.len());
        let device = String::from_utf16_lossy(&raw[..end])
            .trim_end_matches('\\')
            .to_ascii_lowercase();
        (!device.is_empty()).then_some(device)
    }

    let mut result = BTreeMap::new();
    // SAFETY: GetLogicalDrives has no pointer inputs and returns a bit mask.
    let drives = unsafe { GetLogicalDrives() };
    for index in 0..26u32 {
        if drives & (1 << index) == 0 {
            continue;
        }
        let letter = (b'A' + index as u8) as char;
        let drive = format!("{letter}:");
        if let Some(device) = query_dos_device(&drive) {
            result.insert(device, format!("{}:", letter.to_ascii_lowercase()));
        }
    }

    // Volumes mounted only at NTFS directories have no drive-letter DOS
    // device. Enumerate volume GUID names, map each GUID device object to its
    // harddisk device, and use one mount path as a fallback identity. Drive
    // letters remain preferred when both aliases exist.
    let mut volume_name = vec![0u16; 1024];
    // SAFETY: volume_name is a valid writable buffer for the supplied count.
    let find = unsafe { FindFirstVolumeW(volume_name.as_mut_ptr(), volume_name.len() as u32) };
    if find.is_null() || find == INVALID_HANDLE_VALUE {
        return result;
    }
    loop {
        let end = volume_name
            .iter()
            .position(|unit| *unit == 0)
            .unwrap_or(volume_name.len());
        let volume = String::from_utf16_lossy(&volume_name[..end]);
        let dos_volume_name = volume
            .strip_prefix("\\\\?\\")
            .unwrap_or(&volume)
            .trim_end_matches('\\');
        if let Some(device) = query_dos_device(dos_volume_name)
            && !result.contains_key(&device)
        {
            let volume_wide = volume.encode_utf16().chain(Some(0)).collect::<Vec<u16>>();
            let mut mount_names = vec![0u16; 32768];
            let mut returned = 0u32;
            // SAFETY: both wide buffers are valid for the supplied capacities;
            // `returned` is writable for the call. The output is a multi-SZ
            // sequence of null-terminated mount paths.
            let success = unsafe {
                GetVolumePathNamesForVolumeNameW(
                    volume_wide.as_ptr(),
                    mount_names.as_mut_ptr(),
                    mount_names.len() as u32,
                    &mut returned,
                )
            };
            if success != 0 {
                let paths = parse_volume_mount_paths(&mount_names, returned as usize);
                if let Some(mount) = select_fallback_mount_path(paths) {
                    result.insert(device, mount);
                }
            }
        }
        // SAFETY: `find` is the live FindFirstVolume handle and volume_name
        // remains a valid writable buffer for the supplied count.
        let next =
            unsafe { FindNextVolumeW(find, volume_name.as_mut_ptr(), volume_name.len() as u32) };
        if next == 0 {
            break;
        }
    }
    // SAFETY: `find` is a live FindFirstVolume handle closed exactly once.
    unsafe {
        let _ = FindVolumeClose(find);
    }
    result
}

#[cfg(windows)]
fn parse_volume_mount_paths(units: &[u16], used: usize) -> Vec<String> {
    let used = used.min(units.len());
    let mut paths = Vec::new();
    let mut start = 0usize;
    for index in 0..used {
        if units[index] != 0 {
            continue;
        }
        if index > start {
            let mount = String::from_utf16_lossy(&units[start..index])
                .trim_end_matches('\\')
                .to_ascii_lowercase();
            if !mount.is_empty() {
                paths.push(mount);
            }
        }
        start = index + 1;
    }
    paths
}

#[cfg(windows)]
fn select_fallback_mount_path(mut paths: Vec<String>) -> Option<String> {
    paths.sort();
    paths.into_iter().min_by_key(|path| path.len())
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

    #[cfg(windows)]
    fn short_path(path: &std::path::Path) -> Option<String> {
        use std::os::windows::ffi::OsStrExt;

        use windows_sys::Win32::Storage::FileSystem::GetShortPathNameW;

        let input = path
            .as_os_str()
            .encode_wide()
            .chain(Some(0))
            .collect::<Vec<u16>>();
        let mut output = vec![0u16; 32768];
        // SAFETY: both strings are valid null-terminated UTF-16 buffers for
        // the duration of the call, and output has the supplied capacity.
        let length =
            unsafe { GetShortPathNameW(input.as_ptr(), output.as_mut_ptr(), output.len() as u32) };
        if length == 0 || length as usize >= output.len() {
            return None;
        }
        Some(String::from_utf16_lossy(&output[..length as usize]))
    }

    #[cfg(windows)]
    #[test]
    fn canonical_file_identity_expands_short_names_in_existing_ancestors() {
        let root = tempfile::tempdir().expect("tempdir");
        let long_dir = root.path().join("very-long-capture-directory");
        std::fs::create_dir(&long_dir).expect("long directory");
        let Some(short_dir) = short_path(&long_dir) else {
            return;
        };
        if short_dir == long_dir.display().to_string() {
            // 8.3 name generation can be disabled per volume; there is no
            // short-name fixture to validate on such systems.
            return;
        }
        let short_missing = format!("{short_dir}\\missing-file.txt");
        let long_missing = long_dir.join("missing-file.txt");
        assert_eq!(
            canonical_file_identity(&short_missing),
            canonical_file_identity(&long_missing.display().to_string())
        );
    }

    #[test]
    fn unc_network_identities_match_kernel_and_canonical_forms() {
        let volume_map = BTreeMap::new();
        let expected = r"\\localhost\c$\dir\file.txt";
        assert_eq!(
            normalize_path_identity_with_volume_map(
                r"\Device\Mup\LocalHost\C$\Dir\File.txt",
                &volume_map
            ),
            expected
        );
        assert_eq!(
            normalize_path_identity_with_volume_map(
                r"\\?\UNC\LocalHost\C$\Dir\File.txt",
                &volume_map
            ),
            expected
        );
        assert_eq!(
            normalize_path_identity_with_volume_map("//localhost/C$/Dir/File.txt", &volume_map),
            expected
        );
        assert_eq!(
            normalize_path_identity_with_volume_map(
                r"\Device\LanmanRedirector\LocalHost\C$\Dir\File.txt",
                &volume_map
            ),
            expected
        );
        assert_eq!(
            normalize_path_identity_with_volume_map(
                r"\Device\Mup\;LanmanRedirector\;Z:00000000000284bb\LocalHost\C$\Dir\File.txt",
                &volume_map
            ),
            expected
        );
        assert_eq!(
            normalize_path_identity_with_volume_map(
                r"\Device\LanmanRedirector\;Z:00000000000284bb\LocalHost\C$\Dir\File.txt",
                &volume_map
            ),
            expected
        );
        assert_eq!(
            relative_path_identity_with_volume_map(
                r"\Device\Mup\LocalHost\C$\Dir\File.txt",
                r"\\localhost\c$\dir",
                &volume_map
            )
            .as_deref(),
            Some("file.txt")
        );
    }

    #[test]
    fn registry_identity_normalizes_hives() {
        assert_eq!(
            registry_path_identity(r"\Registry\Machine\Software\Fixture"),
            r"hklm\software\fixture"
        );
    }

    #[cfg(windows)]
    #[test]
    fn registry_scope_identity_expands_current_user_aliases() {
        let sid = current_user_sid().expect("current user SID");
        assert_eq!(
            registry_scope_identity(r"HKCU\Software\Fixture"),
            format!("hkusers\\{}\\software\\fixture", sid.to_lowercase())
        );
        assert_eq!(
            registry_scope_identity(r"HKEY_CURRENT_USER\Software\Fixture"),
            format!("hkusers\\{}\\software\\fixture", sid.to_lowercase())
        );
    }

    #[test]
    fn registry_identity_expands_users_hive_aliases() {
        assert_eq!(
            registry_path_identity(r"HKU\S-1-5-21-100\Software\Fixture"),
            r"hkusers\s-1-5-21-100\software\fixture"
        );
        assert_eq!(
            registry_path_identity(r"HKEY_USERS\S-1-5-21-100\Software\Fixture"),
            r"hkusers\s-1-5-21-100\software\fixture"
        );
    }

    #[cfg(windows)]
    #[test]
    fn volume_mount_paths_parse_multi_sz_and_choose_deterministic_fallback() {
        let units = "C:\\Mount\\Longer\\\0C:\\M\\\0\0"
            .encode_utf16()
            .collect::<Vec<u16>>();
        assert_eq!(
            parse_volume_mount_paths(&units, units.len()),
            vec!["c:\\mount\\longer".to_string(), "c:\\m".to_string()]
        );
        assert_eq!(
            select_fallback_mount_path(parse_volume_mount_paths(&units, units.len())).as_deref(),
            Some("c:\\m")
        );

        let unterminated = "C:\\Unterminated".encode_utf16().collect::<Vec<u16>>();
        assert!(parse_volume_mount_paths(&unterminated, unterminated.len()).is_empty());
    }
}
