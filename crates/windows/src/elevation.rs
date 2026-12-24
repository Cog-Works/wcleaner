//! Decides whether an approved plan strictly needs administrator rights.
//!
//! The helper process is the same either way and checks the same approval.
//! Only the Windows prompt differs. Every check here is read-only: it asks
//! Windows whether this user could make the change and closes the handle.
//! Anything that cannot be proven to work without admin rights asks for them.
use crate::registry_wide;
use std::path::{Path, PathBuf};
use wcleaner_core::{AccountScope, CleanupTarget, OperationPlan, ReviewedSource, normalize_path};
use windows_sys::Win32::{
    Foundation::{CloseHandle, ERROR_ACCESS_DENIED, GetLastError, INVALID_HANDLE_VALUE},
    Storage::FileSystem::{
        CreateFileW, DELETE, FILE_ADD_FILE, FILE_ADD_SUBDIRECTORY, FILE_DELETE_CHILD,
        FILE_FLAG_BACKUP_SEMANTICS, FILE_FLAG_OPEN_REPARSE_POINT, FILE_GENERIC_READ,
        FILE_GENERIC_WRITE, FILE_SHARE_DELETE, FILE_SHARE_READ, FILE_SHARE_WRITE, FILE_WRITE_DATA,
        OPEN_EXISTING, WRITE_DAC, WRITE_OWNER,
    },
    System::Threading::{OpenProcess, PROCESS_QUERY_LIMITED_INFORMATION, PROCESS_TERMINATE},
};

/// Files inside a folder outside the user's own application data are checked
/// one by one, up to this many.
const MAX_PROBED_FILES: usize = 20_000;

/// Backups of changes that ran with admin rights. Only SYSTEM and
/// administrators can open it.
pub fn machine_backup_vault() -> PathBuf {
    PathBuf::from(r"C:\ProgramData\WCleaner\BackupVault")
}

/// Backups of changes that ran as the signed-in user. A process with admin
/// rights must never trust this folder, because any program of that user can
/// write to it.
pub fn user_backup_vault() -> Option<PathBuf> {
    let local = PathBuf::from(std::env::var_os("LOCALAPPDATA")?);
    local
        .is_absolute()
        .then(|| local.join("WCleaner").join("BackupVault"))
}

/// Where this process keeps backups. The choice follows the rights the
/// process really has, never what a caller claims.
pub fn default_backup_vault() -> PathBuf {
    match crate::current_process_is_elevated() {
        Some(false) => user_backup_vault().unwrap_or_else(machine_backup_vault),
        _ => machine_backup_vault(),
    }
}

/// Prepares the vault with the protection that fits the current rights.
pub fn ensure_backup_vault(vault: &Path) -> Result<(), crate::VaultSecurityError> {
    if crate::current_process_is_elevated() != Some(false) {
        if vault == machine_backup_vault()
            && let Some(parent) = vault.parent()
        {
            // First, so that nobody can prepare anything inside in between.
            crate::ensure_protected_directory(parent)?;
        }
        return crate::ensure_protected_backup_vault(vault);
    }
    if vault.ancestors().any(crate::path_is_reparse_point) {
        return Err(crate::VaultSecurityError::Security(
            "backup folder path must not contain a link".into(),
        ));
    }
    std::fs::create_dir_all(vault)
        .map_err(|error| crate::VaultSecurityError::Create(error.to_string()))
}

/// Whether Windows must ask for admin rights before this plan can run.
pub fn plan_needs_admin(plan: &OperationPlan) -> bool {
    plan.account_scope == AccountScope::AllUsers
        || plan.targets.is_empty()
        || plan.targets.iter().any(target_needs_admin)
}

/// Whether only this account's or the computer's programs can own the item: it
/// is inside the user's own profile folder or their part of the registry.
pub fn belongs_to_current_user(target: &CleanupTarget) -> bool {
    let CleanupTarget::ReviewedLeftover { source, .. } = target else {
        return false;
    };
    match source {
        ReviewedSource::RegistryKey { path, .. } => !registry_needs_admin(path),
        ReviewedSource::File { path, .. } => {
            std::env::var("USERPROFILE").is_ok_and(|profile| inside_profile(path, &profile))
        }
    }
}

fn inside_profile(path: &str, profile: &str) -> bool {
    let (path, profile) = (normalize_path(path), normalize_path(profile));
    let profile = profile.trim_end_matches('\\');
    // A profile is at least two folders deep, such as C:\Users\name.
    profile.contains(r":\")
        && profile.split('\\').count() >= 3
        && !path.split('\\').any(|part| matches!(part, "." | ".."))
        && path != profile
        && wcleaner_core::path_is_within_normalized(&path, profile)
}

fn target_needs_admin(target: &CleanupTarget) -> bool {
    match target {
        // One protected temporary file is not worth a prompt. It is left in
        // place and named in the report.
        CleanupTarget::JunkFile { .. } => false,
        CleanupTarget::File { path } | CleanupTarget::Directory { path } => {
            removal_needs_admin(Path::new(path))
        }
        // Outside the user's own profile another account's program could own the
        // file, and Windows shows those programs to administrators only.
        CleanupTarget::ReviewedLeftover {
            source: ReviewedSource::File { path, .. },
            ..
        } => !belongs_to_current_user(target) || removal_needs_admin(Path::new(path)),
        CleanupTarget::RegistryKey { path, .. }
        | CleanupTarget::ReviewedLeftover {
            source: ReviewedSource::RegistryKey { path, .. },
            ..
        } => registry_needs_admin(path),
        CleanupTarget::RegistryValue { key_path, .. } => registry_needs_admin(key_path),
        CleanupTarget::StartupEntry { source, .. }
        | CleanupTarget::StartupEntryAddition { source, .. }
        | CleanupTarget::StartupEntryRemoval { source, .. } => registry_needs_admin(source),
        CleanupTarget::StartupFolderEntryRemoval { command, .. } => {
            removal_needs_admin(Path::new(command))
        }
        CleanupTarget::StartupFolderEntryAddition { link_path, .. } => Path::new(link_path)
            .parent()
            .is_none_or(|folder| denied(folder, FILE_ADD_FILE)),
        CleanupTarget::InstallListingRemoval { registry_key, .. }
        | CleanupTarget::InstallListingRename { registry_key, .. } => {
            registry_needs_admin(registry_key)
        }
        CleanupTarget::FirefoxExtensionRemoval { profile_root, .. }
        | CleanupTarget::FirefoxExtensionBatchRemoval { profile_root, .. } => {
            removal_needs_admin(Path::new(profile_root))
        }
        CleanupTarget::BrowserProfileCategoryCleanup {
            profile_root,
            expected_paths,
            ..
        } => {
            removal_needs_admin(Path::new(profile_root))
                || expected_paths
                    .iter()
                    .map(Path::new)
                    .filter(|path| path.is_absolute())
                    .any(removal_needs_admin)
        }
        CleanupTarget::SecureErasure { path, .. } => {
            denied(Path::new(path), FILE_GENERIC_WRITE) || removal_needs_admin(Path::new(path))
        }
        CleanupTarget::ProcessTermination { process_id, .. } => process_needs_admin(*process_id),
        // Windows removes and resets a person's own Store apps without admin
        // rights. Removing an app for everyone is `AccountScope::AllUsers`.
        CleanupTarget::StoreAppPackage { .. }
        | CleanupTarget::StoreAppPackageSkipped { .. }
        | CleanupTarget::StoreAppPackageReset { .. } => false,
        // Services and tasks are machine-wide, a restore point comes before a
        // vendor uninstaller, and the rest act on a whole volume or trace
        // other programs.
        CleanupTarget::ServiceStartType { .. }
        | CleanupTarget::ServiceAddition { .. }
        | CleanupTarget::ServiceRemoval { .. }
        | CleanupTarget::ScheduledTaskAddition { .. }
        | CleanupTarget::ScheduledTaskRemoval { .. }
        | CleanupTarget::ScheduledTaskState { .. }
        | CleanupTarget::InstallEntry { .. }
        | CleanupTarget::FreeSpaceWipe { .. }
        | CleanupTarget::WindowsToolLaunch { .. }
        | CleanupTarget::MonitoredInstallerCapture { .. } => true,
    }
}

/// People own their part of the registry, except for the policy keys, which
/// they can only read.
fn registry_needs_admin(key: &str) -> bool {
    let key = key.replace('/', r"\").to_ascii_lowercase();
    let Some(rest) = key
        .strip_prefix(r"hkcu\")
        .or_else(|| key.strip_prefix(r"hkey_current_user\"))
    else {
        return true;
    };
    [
        r"software\policies",
        r"software\microsoft\windows\currentversion\policies",
    ]
    .iter()
    .any(|policy| {
        rest.strip_prefix(policy)
            .is_some_and(|tail| tail.is_empty() || tail.starts_with('\\'))
    })
}

/// Moving a file to the vault reads it and removes its name. Putting it back
/// later has to create it in the same folder, so both must be possible.
fn removal_needs_admin(path: &Path) -> bool {
    let Ok(metadata) = std::fs::symlink_metadata(path) else {
        // Already gone, or unreadable. Ask Windows which one it is.
        return denied(path, FILE_GENERIC_READ);
    };
    if denied(path, DELETE | FILE_GENERIC_READ)
        || path
            .parent()
            .is_none_or(|folder| denied(folder, FILE_ADD_FILE | FILE_ADD_SUBDIRECTORY))
    {
        return true;
    }
    if !metadata.is_dir() || crate::path_is_reparse_point(path) || in_own_app_data(path) {
        return false;
    }
    let mut folders = vec![path.to_path_buf()];
    let mut probed = 0;
    while let Some(folder) = folders.pop() {
        let Ok(entries) = std::fs::read_dir(&folder) else {
            return true;
        };
        for entry in entries {
            let Ok(entry) = entry else { return true };
            probed += 1;
            let path = entry.path();
            if probed > MAX_PROBED_FILES || denied(&path, DELETE | FILE_GENERIC_READ) {
                return true;
            }
            if entry.file_type().is_ok_and(|kind| kind.is_dir())
                && !crate::path_is_reparse_point(&path)
            {
                folders.push(path);
            }
        }
    }
    false
}

/// Windows gives people full control over everything in their own application
/// data, so a folder there does not need a check of every file.
fn in_own_app_data(path: &Path) -> bool {
    let path = wcleaner_core::normalize_path(&path.to_string_lossy());
    ["LOCALAPPDATA", "APPDATA"].iter().any(|name| {
        std::env::var(name).is_ok_and(|root| {
            let root = wcleaner_core::normalize_path(&root);
            let root = root.trim_end_matches('\\');
            root.len() > 3
                && path
                    .strip_prefix(root)
                    .is_some_and(|rest| rest.starts_with('\\'))
        })
    })
}

/// True only when Windows refuses the access itself. A missing or busy file is
/// for the helper to report and is no reason to ask for admin rights.
fn denied(path: &Path, access: u32) -> bool {
    let wide = registry_wide(&path.to_string_lossy());
    // SAFETY: `wide` is null-terminated and outlives the call. The remaining
    // pointers are null, which CreateFileW documents as optional. The handle
    // is checked, never used for a change, and closed exactly once.
    unsafe {
        let handle = CreateFileW(
            wide.as_ptr(),
            access,
            FILE_SHARE_READ | FILE_SHARE_WRITE | FILE_SHARE_DELETE,
            std::ptr::null(),
            OPEN_EXISTING,
            FILE_FLAG_BACKUP_SEMANTICS | FILE_FLAG_OPEN_REPARSE_POINT,
            std::ptr::null_mut(),
        );
        if handle == INVALID_HANDLE_VALUE {
            return GetLastError() == ERROR_ACCESS_DENIED;
        }
        CloseHandle(handle);
        false
    }
}

/// Whether this user can neither change the helper nor put another file next to
/// it, as in Program Files. Admin rights may only be kept for such a helper: in
/// any other folder a program of the user could replace it, or add a library
/// that it loads, and get those rights without a prompt.
pub(crate) fn helper_is_protected(helper: &Path) -> bool {
    let all_denied = |path: &Path, rights: &[u32]| rights.iter().all(|right| denied(path, *right));
    all_denied(helper, &[FILE_WRITE_DATA, DELETE, WRITE_DAC, WRITE_OWNER])
        && helper.parent().is_some_and(|folder| {
            all_denied(
                folder,
                &[
                    FILE_ADD_FILE,
                    FILE_ADD_SUBDIRECTORY,
                    FILE_DELETE_CHILD,
                    DELETE,
                    WRITE_DAC,
                    WRITE_OWNER,
                ],
            )
        })
}

fn process_needs_admin(process_id: u32) -> bool {
    // SAFETY: OpenProcess returns null or an owned handle, which is closed
    // exactly once. Nothing is done to the process.
    unsafe {
        let process = OpenProcess(
            PROCESS_TERMINATE | PROCESS_QUERY_LIMITED_INFORMATION,
            0,
            process_id,
        );
        if process.is_null() {
            return GetLastError() == ERROR_ACCESS_DENIED;
        }
        CloseHandle(process);
        false
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use wcleaner_core::{Module, RegistryView};

    fn plan(account_scope: AccountScope, targets: Vec<CleanupTarget>) -> OperationPlan {
        OperationPlan {
            id: "op".into(),
            module: Module::JunkFiles,
            account_scope,
            scan_intensity: None,
            targets,
            requested_by_sid: "S-1-5-user".into(),
            created_epoch_seconds: 1,
        }
    }

    fn file(path: &Path) -> CleanupTarget {
        CleanupTarget::File {
            path: path.display().to_string(),
        }
    }

    #[test]
    fn rights_are_kept_only_for_a_helper_that_the_user_cannot_replace() {
        let temp = tempfile::tempdir().unwrap();
        let helper = temp.path().join("helper.exe");
        assert!(!helper_is_protected(&helper), "missing");
        std::fs::write(&helper, b"x").unwrap();
        assert!(!helper_is_protected(&helper), "a folder of the user");

        // A read-only helper in a folder that takes new files is not enough.
        let denied = std::process::Command::new("icacls")
            .arg(&helper)
            .args(["/inheritance:r", "/grant", "*S-1-1-0:(RX)"])
            .output()
            .unwrap();
        assert!(denied.status.success(), "{denied:?}");
        assert!(!helper_is_protected(&helper), "a library can be added");

        if crate::current_process_is_elevated() == Some(false) {
            let system = Path::new(r"C:\Windows\System32\msiexec.exe");
            assert!(helper_is_protected(system));
        }
    }

    #[test]
    fn junk_and_own_files_never_ask_but_one_machine_change_does() {
        let temp = tempfile::tempdir().unwrap();
        let own = temp.path().join("own.log");
        std::fs::write(&own, b"x").unwrap();
        let junk = CleanupTarget::JunkFile {
            path: r"C:\Windows\Temp\held.tmp".into(),
            size_bytes: 1,
            modified_unix_seconds: None,
        };
        let missing = file(&temp.path().join("gone.log"));
        let folder = CleanupTarget::Directory {
            path: temp.path().display().to_string(),
        };
        let own = vec![junk, file(&own), missing, folder];
        assert!(!plan_needs_admin(&plan(
            AccountScope::CurrentUser,
            own.clone()
        )));
        assert!(plan_needs_admin(&plan(AccountScope::AllUsers, own.clone())));
        let service = CleanupTarget::ServiceStartType {
            service_name: "fixture".into(),
            desired_start_type: 3,
        };
        let mixed = own.into_iter().chain([service]).collect();
        assert!(plan_needs_admin(&plan(AccountScope::CurrentUser, mixed)));
        assert!(plan_needs_admin(&plan(AccountScope::CurrentUser, vec![])));
        assert_eq!(std::fs::read_dir(temp.path()).unwrap().count(), 1);
    }

    #[test]
    fn only_items_in_the_own_profile_belong_to_the_user() {
        let me = r"C:\Users\me";
        for (path, own) in [
            (r"c:\users\ME\appdata\local\fixture\a.bin", true),
            (r"C:\Users\me2\AppData\Local\fixture\a.bin", false),
            (r"C:\Users\me\..\other\a.bin", false),
            (r"C:\ProgramData\fixture\a.bin", false),
            (r"D:\Games\fixture\a.bin", false),
            (me, false),
        ] {
            assert_eq!(inside_profile(path, me), own, "{path}");
        }
        for broken in ["", r"C:\", "C:", r"C:\Users"] {
            assert!(!inside_profile(r"C:\Users\me\a.bin", broken), "{broken}");
        }
    }

    #[test]
    fn only_the_users_own_registry_outside_policies_is_free() {
        for (key, needed) in [
            (r"HKCU\Software\Vendor", false),
            (r"hkey_current_user\Software\Vendor", false),
            (r"HKCU\Software\PoliciesOfVendor", false),
            (r"HKCU\Software\Policies\Vendor", true),
            (
                r"HKCU\Software\Microsoft\Windows\CurrentVersion\Policies",
                true,
            ),
            (r"HKLM\Software\Vendor", true),
            (r"HKU\S-1-5-21-1\Software\Vendor", true),
            (r"HKCUX\Software", true),
            ("HKCU", true),
        ] {
            assert_eq!(registry_needs_admin(key), needed, "{key}");
            let target = CleanupTarget::RegistryKey {
                path: key.into(),
                view: RegistryView::X64,
            };
            assert_eq!(
                plan_needs_admin(&plan(AccountScope::CurrentUser, vec![target])),
                needed,
                "{key}"
            );
        }
    }

    #[test]
    fn the_two_vaults_stay_apart() {
        let machine = machine_backup_vault();
        let user = user_backup_vault().expect("LOCALAPPDATA is set on Windows");
        assert_ne!(machine, user);
        let expected = if crate::current_process_is_elevated() == Some(false) {
            user
        } else {
            machine
        };
        assert_eq!(default_backup_vault(), expected);
    }

    #[test]
    fn asking_about_a_process_does_not_end_it() {
        assert!(!process_needs_admin(std::process::id()));
        assert!(!process_needs_admin(u32::MAX - 3), "already gone");
    }
}
