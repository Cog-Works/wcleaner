mod update_channel;
pub use update_channel::{STANDALONE_UPDATE_BLOCKED, standalone_updates_allowed};

use std::os::windows::ffi::OsStrExt;

use thiserror::Error;
use wcleaner_core::{
    AccountScope, Confidence, EvidenceKind, InstallEntry, InstallKind, OwnershipEvidence,
    RegistryView, approval_fingerprint, stable_hex_digest,
};
use wcleaner_scanner::{FileScanRoot, RegistryScanRoot};
use windows::Win32::Foundation::{
    CloseHandle, ERROR_ACCESS_DENIED, ERROR_MORE_DATA, ERROR_NO_MORE_ITEMS, ERROR_SUCCESS, HLOCAL,
    LocalFree,
};
use windows::Win32::Security::Authorization::ConvertSidToStringSidW;
use windows::Win32::Security::{
    GetTokenInformation, TOKEN_ELEVATION, TOKEN_QUERY, TOKEN_USER, TokenElevation, TokenUser,
};
use windows::Win32::System::ApplicationInstallationAndServicing::{
    INSTALLPROPERTY_INSTALLLOCATION, INSTALLPROPERTY_LOCALPACKAGE, INSTALLPROPERTY_PRODUCTNAME,
    INSTALLPROPERTY_PUBLISHER, INSTALLPROPERTY_VERSIONSTRING, MSIINSTALLCONTEXT,
    MSIINSTALLCONTEXT_MACHINE, MSIINSTALLCONTEXT_USERMANAGED, MSIINSTALLCONTEXT_USERUNMANAGED,
    MsiEnumProductsExW, MsiGetProductInfoExW,
};
use windows::Win32::System::Threading::{GetCurrentProcess, OpenProcessToken};
use windows::core::{PCWSTR, PWSTR, w};
use windows_registry::{CURRENT_USER, Key, LOCAL_MACHINE, USERS};

mod background_powershell;
mod elevation;
mod icons;
mod leftovers;
mod person;
mod recycle_bin;
mod restore_point;
mod setup;
mod standby;
mod store_app_inventory;
mod store_app_operations;
mod store_policy;
pub use elevation::{
    default_backup_vault, ensure_backup_vault, machine_backup_vault, plan_needs_admin,
    user_backup_vault,
};
pub use icons::{
    PROGRAM_ICON_SIZE, apply_window_icons, has_program_icon_fallback, program_icon,
    program_icon_for_entry,
};
pub use leftovers::{
    UninstalledLeftovers, delete_empty_registry_parents, leftovers_after_uninstall,
    uninstalled_search_locations,
};
pub use person::signed_in_first_name;
pub use recycle_bin::WindowsRecycleBinIo;
pub use restore_point::*;
pub use setup::*;
pub use standby::{ask_for_admin_once, launch_worker_from_standby, serve_standby};
pub use store_app_inventory::*;
pub use store_app_operations::*;
pub use store_policy::{store_channel, validate_store_operation, validate_store_plan};

const UNINSTALL_KEY: &str = r"Software\Microsoft\Windows\CurrentVersion\Uninstall";

pub const DESKTOP_INSTALL_DISCOVERY_FIXTURE_SCHEMA_VERSION: u32 = 1;

#[derive(Clone, Copy, Debug, Eq, PartialEq, serde::Serialize, serde::Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum MsiInstallContext {
    Machine,
    UserManaged,
    UserUnmanaged,
}

#[derive(Clone, Debug, Eq, PartialEq, serde::Serialize, serde::Deserialize)]
#[serde(tag = "source", rename_all = "snake_case")]
pub enum DesktopInstallSourceRecord {
    UninstallRegistry {
        registry_key: String,
        registry_view: RegistryView,
        display_name: String,
        version: Option<String>,
        publisher: Option<String>,
        install_location: Option<String>,
        uninstall_command: Option<String>,
        quiet_uninstall_command: Option<String>,
        product_id: Option<String>,
        owner_sid: Option<String>,
        size_bytes: Option<u64>,
        #[serde(default)]
        system_component: bool,
    },
    MsiProduct {
        product_id: String,
        context: MsiInstallContext,
        owner_sid: Option<String>,
        display_name: String,
        version: Option<String>,
        publisher: Option<String>,
        install_location: Option<String>,
        #[serde(default)]
        local_package: Option<String>,
    },
}

#[derive(Clone, Debug, Eq, PartialEq, serde::Serialize, serde::Deserialize)]
pub struct DesktopInstallDiscoveryFixture {
    pub schema_version: u32,
    pub source_records: Vec<DesktopInstallSourceRecord>,
    /// Synthetic execution-user context used only by hermetic maintenance
    /// inspection fixtures. Live discovery always uses the process token SID.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub execution_user_sid: Option<String>,
    /// Synthetic enumeration failures used only by hermetic maintenance
    /// fixtures to prove incomplete context evidence fails closed.
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub msi_enumeration_issues: Vec<MsiEnumerationIssue>,
}

impl DesktopInstallDiscoveryFixture {
    pub fn new(source_records: Vec<DesktopInstallSourceRecord>) -> Self {
        Self {
            schema_version: DESKTOP_INSTALL_DISCOVERY_FIXTURE_SCHEMA_VERSION,
            source_records,
            execution_user_sid: None,
            msi_enumeration_issues: Vec::new(),
        }
    }
}

#[derive(Debug, Error)]
pub enum WindowsAdapterError {
    #[error(transparent)]
    Registry(#[from] windows_result::Error),
    #[error("disk space unavailable for {path}: {detail}")]
    DiskSpace { path: String, detail: String },
    #[error("Windows API failure in {operation}: {detail}")]
    Os { operation: String, detail: String },
    #[error(
        "insufficient free space at {path}: required {required_bytes} bytes, available {available_bytes} bytes"
    )]
    InsufficientDiskSpace {
        path: String,
        required_bytes: u64,
        available_bytes: u64,
    },
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct DiskSpace {
    pub free_bytes_available: u64,
    pub total_bytes: u64,
    pub total_free_bytes: u64,
}

pub fn ensure_free_space(
    path: &std::path::Path,
    required_bytes: u64,
) -> Result<DiskSpace, WindowsAdapterError> {
    let space = disk_free_space(path)?;
    if space.free_bytes_available < required_bytes {
        return Err(WindowsAdapterError::InsufficientDiskSpace {
            path: path.display().to_string(),
            required_bytes,
            available_bytes: space.free_bytes_available,
        });
    }
    Ok(space)
}

pub fn disk_free_space(path: &std::path::Path) -> Result<DiskSpace, WindowsAdapterError> {
    let mut probe = path.to_path_buf();
    while !probe.exists() {
        if !probe.pop() {
            return Err(WindowsAdapterError::DiskSpace {
                path: path.display().to_string(),
                detail: "no existing parent directory".into(),
            });
        }
    }
    let wide: Vec<u16> = probe
        .as_os_str()
        .encode_wide()
        .chain(std::iter::once(0))
        .collect();
    let mut free_bytes_available = 0u64;
    let mut total_bytes = 0u64;
    let mut total_free_bytes = 0u64;
    // SAFETY: `wide` is a null-terminated UTF-16 buffer that outlives the call,
    // and the three output pointers reference valid writable u64 values.
    let result = unsafe {
        windows_sys::Win32::Storage::FileSystem::GetDiskFreeSpaceExW(
            wide.as_ptr(),
            &mut free_bytes_available,
            &mut total_bytes,
            &mut total_free_bytes,
        )
    };
    if result == 0 {
        return Err(WindowsAdapterError::DiskSpace {
            path: probe.display().to_string(),
            detail: std::io::Error::last_os_error().to_string(),
        });
    }
    Ok(DiskSpace {
        free_bytes_available,
        total_bytes,
        total_free_bytes,
    })
}

fn push_unique_path(paths: &mut Vec<std::path::PathBuf>, path: std::path::PathBuf) {
    if !paths.iter().any(|existing| existing == &path) {
        paths.push(path);
    }
}

fn program_data_shortcut_locations(program_data: &std::path::Path) -> Vec<std::path::PathBuf> {
    vec![program_data.join(r"Microsoft\Windows\Start Menu\Programs")]
}

fn user_profile_shortcut_locations(profile_root: &std::path::Path) -> Vec<std::path::PathBuf> {
    vec![
        profile_root.join(r"AppData\Roaming\Microsoft\Windows\Start Menu\Programs"),
        profile_root.join("Desktop"),
    ]
}

pub fn default_profile_search_locations() -> Vec<std::path::PathBuf> {
    let mut locations = Vec::new();
    for variable in ["APPDATA", "LOCALAPPDATA", "PROGRAMDATA"] {
        if let Some(value) = std::env::var_os(variable) {
            push_unique_path(&mut locations, std::path::PathBuf::from(value));
        }
    }
    if let Some(value) = std::env::var_os("APPDATA") {
        let app_data = std::path::PathBuf::from(value);
        if let Some(profile_root) = app_data.parent().and_then(|path| path.parent()) {
            for path in user_profile_shortcut_locations(profile_root) {
                push_unique_path(&mut locations, path);
            }
        }
    }
    if let Some(value) = std::env::var_os("PROGRAMDATA") {
        for path in program_data_shortcut_locations(&std::path::PathBuf::from(value)) {
            push_unique_path(&mut locations, path);
        }
    }
    if let Some(value) = std::env::var_os("PUBLIC") {
        push_unique_path(
            &mut locations,
            std::path::PathBuf::from(value).join("Desktop"),
        );
    }
    locations
}

#[derive(Clone, Debug, Default, serde::Serialize)]
pub struct ProfileSearchLocationReport {
    pub locations: Vec<std::path::PathBuf>,
    pub skipped: Vec<String>,
}

fn users_profile_name(path: &std::path::Path) -> Option<String> {
    let root_text = path.to_string_lossy().replace('/', "\\").to_lowercase();
    let parts = root_text
        .split('\\')
        .filter(|part| !part.is_empty())
        .collect::<Vec<_>>();
    if parts.len() == 3 && parts[0].ends_with(':') && parts[1] == "users" {
        let name = parts[2].to_string();
        if !matches!(
            name.as_str(),
            "public" | "default" | "default user" | "all users"
        ) {
            return Some(name);
        }
    }
    None
}

pub fn profile_search_locations_from_roots(
    profile_roots: &[std::path::PathBuf],
    program_data: Option<std::path::PathBuf>,
) -> ProfileSearchLocationReport {
    let mut report = ProfileSearchLocationReport::default();
    let mut candidates = Vec::new();
    if let Some(program_data) = program_data {
        candidates.push(program_data.clone());
        candidates.extend(program_data_shortcut_locations(&program_data));
    }
    if let Some(public) = std::env::var_os("PUBLIC") {
        candidates.push(std::path::PathBuf::from(public).join("Desktop"));
    }
    for root in profile_roots {
        if users_profile_name(root).is_none() {
            report.skipped.push(format!(
                "{} skipped: outside local non-shared Users profile roots",
                root.display()
            ));
            continue;
        }
        candidates.push(root.join(r"AppData\Roaming"));
        candidates.push(root.join(r"AppData\Local"));
        candidates.extend(user_profile_shortcut_locations(root));
    }
    let mut seen = std::collections::HashSet::new();
    for path in candidates {
        let normalized = path.to_string_lossy().replace('/', "\\").to_lowercase();
        if !seen.insert(normalized) {
            continue;
        }
        match std::fs::symlink_metadata(&path) {
            Ok(metadata) if metadata.is_dir() && !metadata.file_type().is_symlink() => {
                report.locations.push(path);
            }
            Ok(_) => report.skipped.push(format!(
                "{} skipped: not a plain directory or redirected link",
                path.display()
            )),
            Err(error) => report
                .skipped
                .push(format!("{} unavailable: {error}", path.display())),
        }
    }
    report.locations.sort();
    report.skipped.sort();
    report.skipped.dedup();
    report
}

fn replace_ascii_case_insensitive(value: &str, needle: &str, replacement: &str) -> String {
    let mut result = String::new();
    let mut remaining = value;
    while let Some(index) = remaining.to_ascii_lowercase().find(needle) {
        result.push_str(&remaining[..index]);
        result.push_str(replacement);
        remaining = &remaining[index + needle.len()..];
    }
    result.push_str(remaining);
    result
}

fn expand_profile_image_path(path: &str) -> String {
    let mut expanded = path.to_string();
    for (variable, env_name) in [
        ("%systemroot%", "SystemRoot"),
        ("%systemdrive%", "SystemDrive"),
        ("%windir%", "SystemRoot"),
        ("%programfiles%", "ProgramFiles"),
        ("%programfiles(x86)%", "ProgramFiles(x86)"),
        ("%programdata%", "ProgramData"),
        ("%appdata%", "APPDATA"),
        ("%localappdata%", "LOCALAPPDATA"),
    ] {
        if let Some(value) = std::env::var_os(env_name) {
            expanded = replace_ascii_case_insensitive(
                &expanded,
                variable,
                &value.to_string_lossy().replace('/', "\\"),
            );
        }
    }
    expanded
}

pub fn all_user_profile_search_locations() -> ProfileSearchLocationReport {
    let mut roots = Vec::new();
    let mut skipped = Vec::new();
    match LOCAL_MACHINE.open(r"SOFTWARE\Microsoft\Windows NT\CurrentVersion\ProfileList") {
        Ok(profile_list) => {
            for sid in profile_list
                .keys()
                .map(|keys| keys.collect::<Vec<_>>())
                .unwrap_or_default()
            {
                match profile_list
                    .open(&sid)
                    .and_then(|key| key.get_string("ProfileImagePath"))
                {
                    Ok(path) => {
                        let expanded = expand_profile_image_path(&path);
                        if expanded.contains('%') {
                            skipped
                                .push(format!("{path} skipped: environment expansion unavailable"));
                        } else {
                            roots.push(std::path::PathBuf::from(expanded));
                        }
                    }
                    Err(error) => skipped.push(format!("profile {sid} unavailable: {error}")),
                }
            }
        }
        Err(error) => skipped.push(format!("ProfileList unavailable: {error}")),
    }
    roots.sort();
    roots.dedup();
    let mut report = profile_search_locations_from_roots(
        &roots,
        std::env::var_os("PROGRAMDATA").map(std::path::PathBuf::from),
    );
    report.skipped.extend(skipped);
    report.skipped.sort();
    report.skipped.dedup();
    report
}

pub fn file_scan_roots_for_install(entry: &InstallEntry) -> Vec<FileScanRoot> {
    file_scan_roots_for_install_in_locations(entry, &default_profile_search_locations()).roots
}

pub fn file_scan_roots_for_install_all_profiles(
    entry: &InstallEntry,
) -> (Vec<FileScanRoot>, ProfileSearchLocationReport) {
    let report = all_user_profile_search_locations();
    (
        file_scan_roots_for_install_in_locations(entry, &report.locations).roots,
        report,
    )
}

fn search_location_is_reparse_point(metadata: &std::fs::Metadata) -> bool {
    if metadata.file_type().is_symlink() {
        return true;
    }
    #[cfg(windows)]
    {
        use std::os::windows::fs::MetadataExt;
        const FILE_ATTRIBUTE_REPARSE_POINT: u32 = 0x400;
        metadata.file_attributes() & FILE_ATTRIBUTE_REPARSE_POINT != 0
    }
    #[cfg(not(windows))]
    false
}

#[derive(Clone, Debug, serde::Serialize)]
pub struct FileScanRootDerivation {
    pub roots: Vec<FileScanRoot>,
    pub skipped_locations: Vec<String>,
}

pub fn file_scan_roots_for_install_in_locations(
    entry: &InstallEntry,
    search_locations: &[std::path::PathBuf],
) -> FileScanRootDerivation {
    let mut roots = Vec::new();
    let mut skipped_locations = Vec::new();
    if let Some(location) = entry
        .install_location
        .as_deref()
        .filter(|value| !value.is_empty())
    {
        roots.push(FileScanRoot::owned_install_path(
            location,
            format!("install location for {}", entry.display_name),
        ));
    }

    let mut exact_names = vec![normalized_match_term(&entry.display_name)];
    if let Some(publisher) = &entry.publisher {
        exact_names.push(normalized_match_term(&format!(
            "{} {}",
            publisher, entry.display_name
        )));
        exact_names.push(normalized_match_term(&format!(
            "{} {}",
            entry.display_name, publisher
        )));
    }
    exact_names.sort();
    exact_names.dedup();

    for location in search_locations {
        let metadata = match std::fs::symlink_metadata(location) {
            Ok(metadata) => metadata,
            Err(error) => {
                skipped_locations.push(format!("{} unavailable: {error}", location.display()));
                continue;
            }
        };
        if !metadata.is_dir() || search_location_is_reparse_point(&metadata) {
            skipped_locations.push(format!(
                "{} skipped: not a plain directory or redirected link",
                location.display()
            ));
            continue;
        }
        let children = match std::fs::read_dir(location) {
            Ok(children) => children,
            Err(error) => {
                skipped_locations.push(format!("{} unreadable: {error}", location.display()));
                continue;
            }
        };
        for child in children.flatten() {
            let child_name = normalized_match_term(&child.file_name().to_string_lossy());
            let shortcut_name = child_name
                .strip_suffix(".lnk")
                .map(str::to_string)
                .unwrap_or_else(|| child_name.clone());
            if exact_names.contains(&child_name) || exact_names.contains(&shortcut_name) {
                roots.push(FileScanRoot {
                    path: child.path(),
                    evidence: vec![
                        OwnershipEvidence {
                            kind: EvidenceKind::DisplayName,
                            detail: format!(
                                "exact profile directory or shortcut name for {}",
                                entry.display_name
                            ),
                            confidence: Confidence::Medium,
                        },
                        OwnershipEvidence {
                            kind: EvidenceKind::InstallPath,
                            detail: "bounded first-level profile location match".into(),
                            confidence: Confidence::Medium,
                        },
                    ],
                    similar_name_only: false,
                    shared_dependency: false,
                });
            }
        }
    }
    roots.sort_by_key(|root| root.path.clone());
    roots.dedup_by(|left, right| left.path == right.path);
    skipped_locations.sort();
    skipped_locations.dedup();
    FileScanRootDerivation {
        roots,
        skipped_locations,
    }
}

fn normalized_match_term(value: &str) -> String {
    value.trim().to_lowercase()
}

pub fn registry_scan_roots_for_install(entry: &InstallEntry) -> Vec<RegistryScanRoot> {
    let view = entry.registry_view.clone().unwrap_or(RegistryView::X64);
    let mut roots = Vec::new();
    if let Some(key_path) = entry
        .registry_key
        .as_deref()
        .filter(|value| !value.is_empty())
    {
        roots.push(RegistryScanRoot {
            key_path: key_path.into(),
            view: view.clone(),
            evidence: vec![OwnershipEvidence {
                kind: EvidenceKind::ProductId,
                detail: format!("registered uninstall key for {}", entry.display_name),
                confidence: Confidence::High,
            }],
            shared_key: false,
            match_terms: vec![],
        });
    }

    let mut terms = vec![entry.display_name.clone()];
    if let Some(product_id) = &entry.product_id {
        terms.push(product_id.clone());
    }
    if let Some(publisher) = &entry.publisher {
        terms.push(publisher.clone());
    }
    terms.retain(|term| !term.trim().is_empty());
    terms.sort_by_key(|term| term.to_lowercase());
    terms.dedup_by(|left, right| left.eq_ignore_ascii_case(right));

    let scopes: &[&str] = match entry.account_scope {
        AccountScope::CurrentUser => &["HKCU"],
        AccountScope::Machine => &["HKLM"],
        AccountScope::AllUsers => &["HKLM", "HKCU"],
    };
    for scope in scopes {
        for suffix in [
            r"Software\Microsoft\Windows\CurrentVersion\Run",
            r"Software\Microsoft\Windows\CurrentVersion\RunOnce",
        ] {
            roots.push(RegistryScanRoot {
                key_path: format!(r"{scope}\{suffix}"),
                view: view.clone(),
                evidence: vec![
                    OwnershipEvidence {
                        kind: EvidenceKind::DisplayName,
                        detail: format!("startup value may reference {}", entry.display_name),
                        confidence: Confidence::Medium,
                    },
                    OwnershipEvidence {
                        kind: EvidenceKind::SharedOwnership,
                        detail: "shared startup key requires value-level evidence".into(),
                        confidence: Confidence::Medium,
                    },
                ],
                shared_key: true,
                match_terms: terms.clone(),
            });
        }
    }
    let original_roots = roots.clone();
    for root in original_roots {
        if !root.key_path.to_ascii_lowercase().starts_with("hklm\\") {
            continue;
        }
        let alternate_view = match root.view {
            RegistryView::X64 => RegistryView::X86,
            RegistryView::X86 => RegistryView::X64,
        };
        if alternate_view != root.view {
            let mut alternate = root;
            alternate.view = alternate_view;
            roots.push(alternate);
        }
    }
    roots.sort_by_key(|root| (root.key_path.to_lowercase(), format!("{:?}", root.view)));
    roots.dedup_by(|left, right| {
        left.key_path.eq_ignore_ascii_case(&right.key_path) && left.view == right.view
    });
    roots
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct ProcessMemoryUsage {
    pub working_set_bytes: u64,
    pub peak_working_set_bytes: u64,
    pub pagefile_bytes: u64,
}

pub fn current_process_memory_usage() -> Result<ProcessMemoryUsage, WindowsAdapterError> {
    let mut counters =
        windows_sys::Win32::System::ProcessStatus::PROCESS_MEMORY_COUNTERS::default();
    counters.cb = std::mem::size_of_val(&counters) as u32;
    // SAFETY: `counters` is a valid writable PROCESS_MEMORY_COUNTERS whose
    // cb field matches its size, and the process handle is borrowed only for
    // the duration of the call.
    let result = unsafe {
        windows_sys::Win32::System::ProcessStatus::GetProcessMemoryInfo(
            GetCurrentProcess().0,
            &mut counters,
            counters.cb,
        )
    };
    if result == 0 {
        return Err(WindowsAdapterError::Os {
            operation: "GetProcessMemoryInfo".into(),
            detail: std::io::Error::last_os_error().to_string(),
        });
    }
    Ok(ProcessMemoryUsage {
        working_set_bytes: counters.WorkingSetSize as u64,
        peak_working_set_bytes: counters.PeakWorkingSetSize as u64,
        pagefile_bytes: counters.PagefileUsage as u64,
    })
}

#[cfg(feature = "test-msi-inventory-override")]
pub const TEST_DESKTOP_INSTALL_FIXTURE_ENV: &str = "WCLEANER_TEST_DESKTOP_INSTALL_FIXTURE";

#[cfg(feature = "test-msi-inventory-override")]
fn test_desktop_install_fixture_path() -> Option<std::path::PathBuf> {
    let value = std::env::var_os(TEST_DESKTOP_INSTALL_FIXTURE_ENV)?;
    if value.is_empty() {
        None
    } else {
        Some(std::path::PathBuf::from(value))
    }
}

/// Desktop install inventory plus any evidence that enumeration was partial.
///
/// Callers that use inventory to prove exclusive ownership must treat a
/// non-empty `issues` list as insufficient evidence and fail closed.
#[derive(Clone, Debug)]
pub struct DesktopInstallDiscovery {
    pub entries: Vec<InstallEntry>,
    pub issues: Vec<String>,
    /// Windows lists what other accounts installed for themselves only to an
    /// administrator. Without those rights this is expected, not a fault.
    pub other_accounts_unread: bool,
}

impl DesktopInstallDiscovery {
    pub fn is_complete(&self) -> bool {
        self.is_complete_for_current_user() && !self.other_accounts_unread
    }

    /// Everything installed for this user or for the whole computer is known.
    /// Enough to judge items in the user's own profile and registry only.
    pub fn is_complete_for_current_user(&self) -> bool {
        self.issues.is_empty()
    }

    /// Whether the list is complete enough to judge who owns `target`.
    pub fn covers(&self, target: &wcleaner_core::CleanupTarget) -> bool {
        self.is_complete()
            || (self.is_complete_for_current_user() && elevation::belongs_to_current_user(target))
    }
}

pub fn discover_desktop_installs() -> Result<Vec<InstallEntry>, WindowsAdapterError> {
    discover_desktop_installs_with_evidence().map(|discovery| discovery.entries)
}

pub fn discover_desktop_installs_with_evidence()
-> Result<DesktopInstallDiscovery, WindowsAdapterError> {
    #[cfg(feature = "test-msi-inventory-override")]
    if let Some(path) = test_desktop_install_fixture_path() {
        return load_desktop_install_discovery_fixture_document(&path)
            .map_err(|detail| WindowsAdapterError::Os {
                operation: format!("load desktop install discovery fixture {}", path.display()),
                detail,
            })
            .and_then(|document| {
                desktop_install_discovery_from_fixture_document(&document).map_err(|detail| {
                    WindowsAdapterError::Os {
                        operation: format!(
                            "parse desktop install discovery fixture {}",
                            path.display()
                        ),
                        detail,
                    }
                })
            });
    }

    let mut entries = Vec::new();
    let mut issues = Vec::new();
    let current_user_sid = current_user_sid();
    for root in [RegistryRoot::CurrentUser, RegistryRoot::LocalMachine] {
        for view in [RegistryView::X64, RegistryView::X86] {
            if let Err(error) = scan_uninstall_view(
                root,
                &view,
                current_user_sid.as_deref(),
                &mut entries,
                &mut issues,
            ) {
                let detail = format!("uninstall registry view unavailable: {error}");
                tracing::debug!(?error, ?root, ?view, "uninstall registry view unavailable");
                issues.push(detail);
            }
        }
    }
    let other_accounts_unread = scan_msi_products(&mut entries, &mut issues);
    Ok(DesktopInstallDiscovery {
        entries: finalize_desktop_install_entries(entries),
        issues,
        other_accounts_unread,
    })
}

#[derive(Clone, Copy, Debug)]
enum RegistryRoot {
    CurrentUser,
    LocalMachine,
}

fn optional_source_text(value: &Option<String>) -> Option<String> {
    value
        .as_deref()
        .map(str::trim)
        .filter(|value| !value.is_empty())
        .map(str::to_string)
}

fn normalize_product_id(value: String) -> String {
    if is_product_guid(&value) {
        value.to_ascii_uppercase()
    } else {
        value
    }
}

fn is_product_guid(value: &str) -> bool {
    let bytes = value.as_bytes();
    if bytes.len() != 38 || bytes[0] != b'{' || bytes[37] != b'}' {
        return false;
    }
    for (index, byte) in bytes.iter().enumerate().take(37).skip(1) {
        if matches!(index, 9 | 14 | 19 | 24) {
            if *byte != b'-' {
                return false;
            }
        } else if !byte.is_ascii_hexdigit() {
            return false;
        }
    }
    true
}

fn uninstall_registry_key_parts(registry_key: &str) -> Result<(RegistryRoot, String), String> {
    let normalized = registry_key.replace('/', "\\");
    for (root_name, root) in [
        ("HKCU", RegistryRoot::CurrentUser),
        ("HKEY_CURRENT_USER", RegistryRoot::CurrentUser),
        ("HKLM", RegistryRoot::LocalMachine),
        ("HKEY_LOCAL_MACHINE", RegistryRoot::LocalMachine),
    ] {
        let prefix = format!(r"{root_name}\{UNINSTALL_KEY}");
        let Some(prefix_part) = normalized.get(..prefix.len()) else {
            continue;
        };
        if !prefix_part.eq_ignore_ascii_case(&prefix) {
            continue;
        }
        let Some(remainder) = normalized.get(prefix.len()..) else {
            continue;
        };
        let Some(child_name) = remainder.strip_prefix('\\') else {
            continue;
        };
        if child_name.is_empty() || child_name.contains('\\') {
            return Err(format!(
                "uninstall registry key must name one direct child key: {registry_key}"
            ));
        }
        return Ok((root, child_name.to_string()));
    }
    Err(format!(
        "uninstall registry key must stay below HKCU/HKLM\\\\{UNINSTALL_KEY}: {registry_key}"
    ))
}

fn required_display_name(value: &str) -> Result<String, String> {
    let display_name = value.trim();
    if display_name.is_empty() {
        Err("display name must not be empty".into())
    } else {
        Ok(display_name.to_string())
    }
}

struct UninstallRegistrySourceRecordView<'a> {
    registry_key: &'a str,
    registry_view: &'a RegistryView,
    display_name: &'a str,
    version: &'a Option<String>,
    publisher: &'a Option<String>,
    install_location: &'a Option<String>,
    uninstall_command: &'a Option<String>,
    quiet_uninstall_command: &'a Option<String>,
    product_id: &'a Option<String>,
    owner_sid: &'a Option<String>,
    size_bytes: Option<u64>,
    system_component: bool,
}

fn install_entry_from_uninstall_registry_record(
    record: UninstallRegistrySourceRecordView<'_>,
) -> Result<InstallEntry, String> {
    let display_name = required_display_name(record.display_name)?;
    let (root, child_name) = uninstall_registry_key_parts(record.registry_key)?;
    let root_name = match root {
        RegistryRoot::CurrentUser => "HKCU",
        RegistryRoot::LocalMachine => "HKLM",
    };
    let registry_key = format!(r"{root_name}\{UNINSTALL_KEY}\{child_name}");
    let product_id = if child_name.starts_with('{') && child_name.ends_with('}') {
        Some(normalize_product_id(child_name))
    } else {
        optional_source_text(record.product_id).map(normalize_product_id)
    };
    let install_location = optional_source_text(record.install_location);
    let uninstall_command = optional_source_text(record.uninstall_command);
    let kind = if product_id.is_some()
        || uninstall_command
            .as_deref()
            .is_some_and(|command| command.to_ascii_lowercase().contains("msiexec"))
    {
        InstallKind::Msi
    } else if uninstall_command.is_some() {
        InstallKind::Exe
    } else {
        InstallKind::Unknown
    };
    let scope = match root {
        RegistryRoot::CurrentUser => AccountScope::CurrentUser,
        RegistryRoot::LocalMachine => AccountScope::Machine,
    };
    let owner_sid = optional_source_text(record.owner_sid);
    if scope == AccountScope::Machine && owner_sid.is_some() {
        return Err(format!(
            "machine uninstall registry record cannot carry a user SID: {registry_key}"
        ));
    }
    let owner_sid = match root {
        RegistryRoot::CurrentUser => owner_sid,
        RegistryRoot::LocalMachine => None,
    };
    let stable_id = stable_install_id(
        product_id.as_deref(),
        owner_sid.as_deref(),
        &scope,
        &format!(
            "{}|{}|{:?}",
            registry_key, display_name, record.registry_view
        ),
    );
    Ok(InstallEntry {
        stable_id,
        display_name,
        version: optional_source_text(record.version),
        publisher: optional_source_text(record.publisher),
        install_location,
        uninstall_command,
        quiet_uninstall_command: optional_source_text(record.quiet_uninstall_command),
        registry_key: Some(registry_key),
        product_id,
        owner_sid,
        registry_view: Some(record.registry_view.clone()),
        account_scope: scope,
        kind,
        size_bytes: record.size_bytes,
        system_component: record.system_component,
        hidden: record.system_component,
    })
}

fn install_entry_from_msi_product_record(
    product_id: &str,
    context: MsiInstallContext,
    owner_sid: &Option<String>,
    display_name: &str,
    version: &Option<String>,
    publisher: &Option<String>,
    install_location: &Option<String>,
) -> Result<InstallEntry, String> {
    let display_name = required_display_name(display_name)?;
    let product_id = product_id.trim();
    if !is_product_guid(product_id) {
        return Err(format!("MSI product ID is not a braced GUID: {product_id}"));
    }
    let product_id = normalize_product_id(product_id.to_string());
    let owner_sid =
        optional_source_text(owner_sid).filter(|sid| !sid.eq_ignore_ascii_case("s-1-1-0"));
    if context == MsiInstallContext::Machine && owner_sid.is_some() {
        return Err(format!(
            "machine MSI product cannot carry a user SID: {product_id}"
        ));
    }
    let scope = if context == MsiInstallContext::Machine {
        AccountScope::Machine
    } else {
        AccountScope::CurrentUser
    };
    let stable_id = stable_install_id(
        Some(&product_id),
        owner_sid.as_deref(),
        &scope,
        &format!("msi|{}|{}", product_id, display_name),
    );
    Ok(InstallEntry {
        stable_id,
        display_name,
        version: optional_source_text(version),
        publisher: optional_source_text(publisher),
        install_location: optional_source_text(install_location),
        uninstall_command: Some(format!("msiexec.exe /x{product_id}")),
        quiet_uninstall_command: Some(format!("msiexec.exe /qn /x{product_id}")),
        registry_key: None,
        product_id: Some(product_id),
        owner_sid,
        registry_view: None,
        account_scope: scope,
        kind: InstallKind::Msi,
        size_bytes: None,
        system_component: false,
        hidden: false,
    })
}

pub fn install_entry_from_source_record(
    record: &DesktopInstallSourceRecord,
) -> Result<InstallEntry, String> {
    match record {
        DesktopInstallSourceRecord::UninstallRegistry {
            registry_key,
            registry_view,
            display_name,
            version,
            publisher,
            install_location,
            uninstall_command,
            quiet_uninstall_command,
            product_id,
            owner_sid,
            size_bytes,
            system_component,
        } => install_entry_from_uninstall_registry_record(UninstallRegistrySourceRecordView {
            registry_key,
            registry_view,
            display_name,
            version,
            publisher,
            install_location,
            uninstall_command,
            quiet_uninstall_command,
            product_id,
            owner_sid,
            size_bytes: *size_bytes,
            system_component: *system_component,
        }),
        DesktopInstallSourceRecord::MsiProduct {
            product_id,
            context,
            owner_sid,
            display_name,
            version,
            publisher,
            install_location,
            local_package: _,
        } => install_entry_from_msi_product_record(
            product_id,
            *context,
            owner_sid,
            display_name,
            version,
            publisher,
            install_location,
        ),
    }
}

pub fn load_desktop_install_discovery_fixture_document(
    path: &std::path::Path,
) -> Result<DesktopInstallDiscoveryFixture, String> {
    let bytes = std::fs::read(path).map_err(|error| {
        format!(
            "failed to read desktop install discovery fixture {}: {error}",
            path.display()
        )
    })?;
    if bytes.len() > 4 * 1024 * 1024 {
        return Err(format!(
            "desktop install discovery fixture {} exceeds the 4 MiB fixture limit",
            path.display()
        ));
    }
    let document: DesktopInstallDiscoveryFixture = serde_json::from_slice(&bytes)
        .map_err(|error| format!("invalid desktop install discovery fixture JSON: {error}"))?;
    if document.schema_version != DESKTOP_INSTALL_DISCOVERY_FIXTURE_SCHEMA_VERSION {
        return Err(format!(
            "unsupported desktop install discovery fixture schema {}; expected {}",
            document.schema_version, DESKTOP_INSTALL_DISCOVERY_FIXTURE_SCHEMA_VERSION
        ));
    }
    if document.source_records.len() > 4096 {
        return Err(format!(
            "desktop install discovery fixture has {} source records; the limit is 4096",
            document.source_records.len()
        ));
    }
    Ok(document)
}

pub fn install_entries_from_desktop_install_discovery_fixture(
    document: &DesktopInstallDiscoveryFixture,
) -> Result<Vec<InstallEntry>, String> {
    let entries = document
        .source_records
        .iter()
        .enumerate()
        .map(|(index, record)| {
            install_entry_from_source_record(record)
                .map_err(|error| format!("source record {index}: {error}"))
        })
        .collect::<Result<Vec<_>, _>>()?;
    Ok(finalize_desktop_install_entries(entries))
}

pub fn desktop_install_discovery_from_fixture_document(
    document: &DesktopInstallDiscoveryFixture,
) -> Result<DesktopInstallDiscovery, String> {
    let entries = install_entries_from_desktop_install_discovery_fixture(document)?;
    let issues = document
        .msi_enumeration_issues
        .iter()
        .map(|issue| {
            format!(
                "msi enumeration incomplete: context {:?}, user scope {:?}, status {}",
                issue.context, issue.user_scope, issue.status
            )
        })
        .collect();
    Ok(DesktopInstallDiscovery {
        entries,
        issues,
        other_accounts_unread: false,
    })
}

pub fn load_desktop_install_discovery_fixture(
    path: &std::path::Path,
) -> Result<Vec<InstallEntry>, String> {
    let document = load_desktop_install_discovery_fixture_document(path)?;
    install_entries_from_desktop_install_discovery_fixture(&document)
}

fn scan_uninstall_view(
    root: RegistryRoot,
    view: &RegistryView,
    current_user_sid: Option<&str>,
    entries: &mut Vec<InstallEntry>,
    issues: &mut Vec<String>,
) -> Result<(), WindowsAdapterError> {
    let parent = match root {
        RegistryRoot::CurrentUser => CURRENT_USER,
        RegistryRoot::LocalMachine => LOCAL_MACHINE,
    };
    let mut options = parent.options();
    options.read();
    match view {
        RegistryView::X64 => options.wow64_64(),
        RegistryView::X86 => options.wow64_32(),
    };
    let uninstall = match options.open(UNINSTALL_KEY) {
        Ok(key) => key,
        // Nothing is installed for this user or in this view. That is a
        // complete answer, not a gap in the inventory.
        Err(error) if registry_error_is_not_found(&error) => return Ok(()),
        Err(error) => return Err(error.into()),
    };
    for child_name in uninstall.keys()? {
        let child = match uninstall.open(&child_name) {
            Ok(child) => child,
            Err(error) => {
                tracing::debug!(?error, child_name, "skipping unreadable uninstall key");
                issues.push(format!("unreadable uninstall key {child_name}: {error}"));
                continue;
            }
        };
        match read_entry(root, view.clone(), current_user_sid, &child_name, &child) {
            Ok(Some(entry)) => entries.push(entry),
            Ok(None) => {}
            Err(error) => issues.push(format!("unreadable uninstall key {child_name}: {error}")),
        }
    }
    Ok(())
}

fn read_entry(
    root: RegistryRoot,
    view: RegistryView,
    current_user_sid: Option<&str>,
    child_name: &str,
    key: &Key,
) -> Result<Option<InstallEntry>, String> {
    let display_name = match key.get_string("DisplayName") {
        Ok(value) => value.trim().to_string(),
        Err(error) if registry_error_is_not_found(&error) => return Ok(None),
        Err(error) => return Err(format!("DisplayName is unreadable: {error}")),
    };
    if display_name.is_empty() {
        return Ok(None);
    }
    let registry_path = format!(
        "{}\\{}\\{}",
        match root {
            RegistryRoot::CurrentUser => "HKCU",
            RegistryRoot::LocalMachine => "HKLM",
        },
        UNINSTALL_KEY,
        child_name
    );
    let product_id = if child_name.starts_with('{') && child_name.ends_with('}') {
        Some(child_name.to_string())
    } else {
        key.get_string("ProductCode")
            .ok()
            .filter(|value| !value.is_empty())
    };
    let owner_sid = match root {
        RegistryRoot::CurrentUser => current_user_sid.map(str::to_string),
        RegistryRoot::LocalMachine => None,
    };
    let record = DesktopInstallSourceRecord::UninstallRegistry {
        registry_key: registry_path,
        registry_view: view,
        display_name,
        version: optional_string(key, "DisplayVersion"),
        publisher: optional_string(key, "Publisher"),
        install_location: optional_string(key, "InstallLocation"),
        uninstall_command: optional_string(key, "UninstallString"),
        quiet_uninstall_command: optional_string(key, "QuietUninstallString"),
        product_id,
        owner_sid,
        size_bytes: key
            .get_u32("EstimatedSize")
            .ok()
            .map(|kb| u64::from(kb) * 1024),
        system_component: key.get_u32("SystemComponent").ok() == Some(1),
    };
    install_entry_from_source_record(&record)
        .map(Some)
        .map_err(|error| format!("uninstall record is invalid: {error}"))
}

fn stable_install_id(
    product_id: Option<&str>,
    owner_sid: Option<&str>,
    scope: &AccountScope,
    fallback: &str,
) -> String {
    let identity = if let Some(product_id) = product_id {
        format!(
            "msi|{:?}|{}|{}",
            scope,
            owner_sid.unwrap_or("machine"),
            product_id.to_ascii_uppercase()
        )
    } else {
        format!("registry|{fallback}")
    };
    stable_hex_digest(identity.as_bytes())
}

/// Returns whether Windows refused to list what other accounts installed.
fn scan_msi_products(entries: &mut Vec<InstallEntry>, issues: &mut Vec<String>) -> bool {
    let everyone = w!("s-1-1-0");
    collect_msi_products(entries, issues, |context, all_users| {
        scan_msi_context_records_detailed(context, all_users.then_some(everyone))
    })
}

fn collect_msi_products(
    entries: &mut Vec<InstallEntry>,
    issues: &mut Vec<String>,
    mut scan: impl FnMut(MSIINSTALLCONTEXT, bool) -> MsiContextRecordScan,
) -> bool {
    let machine = scan(MSIINSTALLCONTEXT_MACHINE, false);
    add_msi_records(MSIINSTALLCONTEXT_MACHINE, machine, entries, issues);
    let mut other_accounts_unread = false;
    for context in [
        MSIINSTALLCONTEXT_USERMANAGED,
        MSIINSTALLCONTEXT_USERUNMANAGED,
    ] {
        let mut everyone = scan(context, true);
        let denied = everyone.error_status == Some(ERROR_ACCESS_DENIED.0);
        if denied {
            other_accounts_unread = true;
            everyone.error_status = None;
        }
        // The user's own products can be read without admin rights. A failure
        // here is still a gap in the inventory.
        let own = (denied || !everyone.saw_success).then(|| scan(context, false));
        add_msi_records(context, everyone, entries, issues);
        if let Some(own) = own {
            add_msi_records(context, own, entries, issues);
        }
    }
    other_accounts_unread
}

fn add_msi_records(
    context: MSIINSTALLCONTEXT,
    scan: MsiContextRecordScan,
    entries: &mut Vec<InstallEntry>,
    issues: &mut Vec<String>,
) {
    if let Some(status) = scan.error_status {
        issues.push(format!(
            "msi enumeration unavailable for context {}: status {status}",
            context.0
        ));
    }
    let record_count = scan.records.len();
    let entries_before = entries.len();
    entries.extend(
        scan.records
            .iter()
            .filter_map(|record| install_entry_from_source_record(record).ok()),
    );
    if entries.len() - entries_before < record_count {
        issues.push(format!(
            "msi enumeration could not normalize {} product record(s) for context {}",
            record_count - (entries.len() - entries_before),
            context.0
        ));
    }
}

struct MsiContextRecordScan {
    saw_success: bool,
    records: Vec<DesktopInstallSourceRecord>,
    error_status: Option<u32>,
}

fn scan_msi_context_records_detailed(
    context: MSIINSTALLCONTEXT,
    user_sid: Option<PCWSTR>,
) -> MsiContextRecordScan {
    scan_msi_context_records_detailed_filtered(context, user_sid, None)
}

fn scan_msi_context_records_detailed_filtered(
    context: MSIINSTALLCONTEXT,
    user_sid: Option<PCWSTR>,
    product_filter: Option<&str>,
) -> MsiContextRecordScan {
    let mut saw_success = false;
    let mut records = Vec::new();
    let mut error_status = None;
    for index in 0u32.. {
        let mut product = [0u16; 39];
        let mut installed_context = MSIINSTALLCONTEXT(0);
        let mut sid_buffer = [0u16; 256];
        let mut sid_len = u32::try_from(sid_buffer.len()).unwrap_or(u32::MAX);
        let status = unsafe {
            // SAFETY: all output buffers are owned, fixed-size, null-terminated
            // writable memory for the duration of the call. `user_sid` is either
            // null or points to a static null-terminated wide string.
            MsiEnumProductsExW(
                PCWSTR::null(),
                user_sid.unwrap_or_default(),
                context.0 as u32,
                index,
                Some(&mut product),
                Some(&mut installed_context),
                Some(PWSTR::from_raw(sid_buffer.as_mut_ptr())),
                Some(&mut sid_len),
            )
        };
        if status == ERROR_NO_MORE_ITEMS.0 {
            break;
        }
        if status != ERROR_SUCCESS.0 {
            tracing::debug!(
                status,
                context = installed_context.0,
                "MSI enumeration unavailable"
            );
            error_status = Some(status);
            break;
        }
        saw_success = true;
        if let Some(filter) = product_filter {
            let Some(product_id) = wide_string(&product) else {
                continue;
            };
            if !product_id.eq_ignore_ascii_case(filter) {
                continue;
            }
        }
        if let Some(record) = read_msi_source_record(&product, installed_context, &sid_buffer) {
            records.push(record);
        }
    }
    MsiContextRecordScan {
        saw_success,
        records,
        error_status,
    }
}

fn read_msi_source_record(
    product: &[u16; 39],
    context: MSIINSTALLCONTEXT,
    sid_buffer: &[u16; 256],
) -> Option<DesktopInstallSourceRecord> {
    let product_id = wide_string(product)?;
    let owner_sid = wide_string(sid_buffer).filter(|sid| !sid.eq_ignore_ascii_case("s-1-1-0"));
    let owner_wide = owner_sid.as_deref().map(wide_null);
    let owner_pcwstr = owner_wide
        .as_ref()
        .map_or(PCWSTR::null(), |value| PCWSTR(value.as_ptr()));
    let product_pcwstr = PCWSTR(product.as_ptr());
    let display_name = msi_property(
        product_pcwstr,
        owner_pcwstr,
        context,
        INSTALLPROPERTY_PRODUCTNAME,
    )
    .filter(|value| !value.trim().is_empty())
    .unwrap_or_else(|| product_id.clone());
    let install_context = if context == MSIINSTALLCONTEXT_MACHINE {
        MsiInstallContext::Machine
    } else if context == MSIINSTALLCONTEXT_USERMANAGED {
        MsiInstallContext::UserManaged
    } else if context == MSIINSTALLCONTEXT_USERUNMANAGED {
        MsiInstallContext::UserUnmanaged
    } else {
        return None;
    };
    Some(DesktopInstallSourceRecord::MsiProduct {
        product_id,
        context: install_context,
        owner_sid,
        display_name,
        version: msi_property(
            product_pcwstr,
            owner_pcwstr,
            context,
            INSTALLPROPERTY_VERSIONSTRING,
        ),
        publisher: msi_property(
            product_pcwstr,
            owner_pcwstr,
            context,
            INSTALLPROPERTY_PUBLISHER,
        ),
        install_location: msi_property(
            product_pcwstr,
            owner_pcwstr,
            context,
            INSTALLPROPERTY_INSTALLLOCATION,
        ),
        local_package: msi_property(
            product_pcwstr,
            owner_pcwstr,
            context,
            INSTALLPROPERTY_LOCALPACKAGE,
        ),
    })
}

fn msi_property(
    product: PCWSTR,
    owner_sid: PCWSTR,
    context: MSIINSTALLCONTEXT,
    property: PCWSTR,
) -> Option<String> {
    let mut len = 0u32;
    let product_ptr = product;
    let first = unsafe {
        // SAFETY: callers pass a valid null-terminated product string that
        // remains constant for the call; `owner_sid` is null or valid for the
        // call. No output buffer is passed; MSI only writes the required
        // length through `len`.
        MsiGetProductInfoExW(
            product_ptr,
            owner_sid,
            context,
            property,
            None,
            Some(&mut len),
        )
    };
    if first != ERROR_SUCCESS.0 && first != ERROR_MORE_DATA.0 {
        return None;
    }
    let mut buffer = vec![0u16; len as usize + 1];
    let mut actual = u32::try_from(buffer.len()).unwrap_or(u32::MAX);
    let status = unsafe {
        // SAFETY: `buffer` is writable for `actual` UTF-16 code units including
        // its terminator and outlives the call. Inputs remain valid and constant.
        MsiGetProductInfoExW(
            product_ptr,
            owner_sid,
            context,
            property,
            Some(PWSTR::from_raw(buffer.as_mut_ptr())),
            Some(&mut actual),
        )
    };
    if status != ERROR_SUCCESS.0 {
        return None;
    }
    wide_string(&buffer).filter(|value| !value.trim().is_empty())
}

fn wide_null(value: &str) -> Vec<u16> {
    value.encode_utf16().chain(std::iter::once(0)).collect()
}

fn wide_string(value: &[u16]) -> Option<String> {
    let len = value
        .iter()
        .position(|unit| *unit == 0)
        .unwrap_or(value.len());
    if len == 0 {
        return None;
    }
    Some(String::from_utf16_lossy(&value[..len]))
}

pub fn approximate_boot_time_epoch_seconds() -> Option<u64> {
    let uptime_ms = unsafe { windows::Win32::System::SystemInformation::GetTickCount64() };
    let now = std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .ok()?
        .as_secs();
    now.checked_sub(uptime_ms / 1000)
}

pub fn current_process_is_elevated() -> Option<bool> {
    unsafe {
        // SAFETY: the process token handle is opened, queried, and closed in
        // this scope. TOKEN_ELEVATION is a fixed-size output structure.
        let mut token = windows::Win32::Foundation::HANDLE::default();
        OpenProcessToken(GetCurrentProcess(), TOKEN_QUERY, &mut token).ok()?;
        let mut elevation = TOKEN_ELEVATION::default();
        let mut needed = 0u32;
        let query_result = GetTokenInformation(
            token,
            TokenElevation,
            Some((&raw mut elevation).cast()),
            std::mem::size_of::<TOKEN_ELEVATION>() as u32,
            &mut needed,
        );
        let _ = CloseHandle(token);
        query_result.ok()?;
        Some(elevation.TokenIsElevated != 0)
    }
}

fn resolve_current_user_sid() -> Option<String> {
    unsafe {
        // SAFETY: the process token handle is opened, queried, and closed in
        // this scope. The token information buffer is sized from the first
        // expected-failure query before being interpreted as TOKEN_USER.
        let mut token = windows::Win32::Foundation::HANDLE::default();
        OpenProcessToken(GetCurrentProcess(), TOKEN_QUERY, &mut token).ok()?;
        let mut needed = 0u32;
        let _ = GetTokenInformation(token, TokenUser, None, 0, &mut needed);
        if needed == 0 {
            let _ = CloseHandle(token);
            return None;
        }
        let mut buffer = vec![0u64; needed as usize / 8 + 1];
        let query_result = GetTokenInformation(
            token,
            TokenUser,
            Some(buffer.as_mut_ptr().cast()),
            needed,
            &mut needed,
        );
        let _ = CloseHandle(token);
        query_result.ok()?;
        let token_user = &*(buffer.as_ptr().cast::<TOKEN_USER>());
        let mut string_sid = PWSTR::null();
        ConvertSidToStringSidW(token_user.User.Sid, &mut string_sid).ok()?;
        let result = string_sid.to_string().ok();
        // SAFETY: ConvertSidToStringSidW allocates `string_sid` with LocalAlloc;
        // it is non-null after success and is freed exactly once here.
        let _ = LocalFree(Some(HLOCAL(string_sid.as_ptr().cast())));
        result
    }
}

pub fn current_user_sid() -> Option<String> {
    static SID: std::sync::LazyLock<Option<String>> =
        std::sync::LazyLock::new(resolve_current_user_sid);
    SID.clone()
}

fn optional_string(key: &Key, name: &str) -> Option<String> {
    key.get_string(name)
        .ok()
        .map(|value| value.trim().to_string())
        .filter(|value| !value.is_empty())
}

fn msi_cached_package_exists(local_package: Option<&str>) -> Option<bool> {
    local_package.and_then(|path| std::path::Path::new(path).try_exists().ok())
}

#[derive(Clone, Debug, Eq, PartialEq, serde::Serialize, serde::Deserialize)]
pub struct MsiProductInstallationInfo {
    pub product_id: String,
    pub context: MsiInstallContext,
    pub owner_sid: Option<String>,
    pub display_name: String,
    pub version: Option<String>,
    pub publisher: Option<String>,
    pub install_location: Option<String>,
    /// Windows Installer cached package path when MSI exposes it. Existence
    /// is read-only evidence; absence does not prove recovery is impossible.
    pub local_package: Option<String>,
    pub local_package_exists: Option<bool>,
}

#[derive(Clone, Copy, Debug, Eq, PartialEq, serde::Serialize, serde::Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum MsiEnumerationUserScope {
    Machine,
    AllUsers,
    CurrentUser,
}

#[derive(Clone, Debug, Eq, PartialEq, serde::Serialize, serde::Deserialize)]
pub struct MsiEnumerationIssue {
    pub context: MsiInstallContext,
    pub user_scope: MsiEnumerationUserScope,
    pub status: u32,
}

#[derive(Clone, Debug, Eq, PartialEq, serde::Serialize, serde::Deserialize)]
pub struct MsiProductInstallationInspection {
    pub installations: Vec<MsiProductInstallationInfo>,
    pub enumeration_complete: bool,
    pub enumeration_issues: Vec<MsiEnumerationIssue>,
}

#[derive(Debug, Error)]
pub enum MsiProductInspectionError {
    #[error("invalid MSI product code: {0}")]
    InvalidProductCode(String),
    #[error("MSI product inspection fixture is invalid: {0}")]
    Fixture(String),
}

fn matching_msi_installation(
    record: &DesktopInstallSourceRecord,
    canonical_product_id: &str,
) -> Option<MsiProductInstallationInfo> {
    let DesktopInstallSourceRecord::MsiProduct {
        product_id: candidate,
        context,
        owner_sid,
        display_name,
        version,
        publisher,
        install_location,
        local_package,
    } = record
    else {
        return None;
    };
    if !candidate.eq_ignore_ascii_case(canonical_product_id) {
        return None;
    }
    let local_package_exists = msi_cached_package_exists(local_package.as_deref());
    Some(MsiProductInstallationInfo {
        product_id: canonical_product_id.to_string(),
        context: *context,
        owner_sid: owner_sid.clone(),
        display_name: display_name.clone(),
        version: version.clone(),
        publisher: publisher.clone(),
        install_location: install_location.clone(),
        local_package: local_package.clone(),
        local_package_exists,
    })
}

fn same_msi_installation_identity(
    left: &MsiProductInstallationInfo,
    right: &MsiProductInstallationInfo,
) -> bool {
    left.context == right.context
        && match left.context {
            MsiInstallContext::Machine => true,
            MsiInstallContext::UserManaged | MsiInstallContext::UserUnmanaged => {
                match (&left.owner_sid, &right.owner_sid) {
                    (Some(left_sid), Some(right_sid)) => left_sid.eq_ignore_ascii_case(right_sid),
                    _ => false,
                }
            }
        }
}

fn push_matching_msi_installations(
    records: &[DesktopInstallSourceRecord],
    canonical_product_id: &str,
    installations: &mut Vec<MsiProductInstallationInfo>,
) {
    for record in records {
        if let Some(installation) = matching_msi_installation(record, canonical_product_id)
            && !installations
                .iter()
                .any(|existing| same_msi_installation_identity(existing, &installation))
        {
            installations.push(installation);
        }
    }
}

fn msi_context_sort_rank(context: MsiInstallContext) -> u8 {
    match context {
        MsiInstallContext::Machine => 0,
        MsiInstallContext::UserManaged => 1,
        MsiInstallContext::UserUnmanaged => 2,
    }
}

fn sort_msi_installations(installations: &mut [MsiProductInstallationInfo]) {
    installations.sort_by(|left, right| {
        msi_context_sort_rank(left.context)
            .cmp(&msi_context_sort_rank(right.context))
            .then_with(|| left.owner_sid.cmp(&right.owner_sid))
            .then_with(|| left.display_name.cmp(&right.display_name))
    });
}

/// Resolve a canonical MSI product code across machine, managed-user, and
/// unmanaged-user installation contexts without executing msiexec. This is
/// read-only maintenance evidence: it never repairs, removes, hides, or
/// changes the product. Cross-user enumeration errors are explicit because a
/// partial context view must never be mistaken for exact resolution.
pub fn inspect_msi_product_installations(
    product_id: &str,
) -> Result<MsiProductInstallationInspection, MsiProductInspectionError> {
    #[cfg(feature = "test-msi-inventory-override")]
    if let Some(path) = test_desktop_install_fixture_path() {
        let document = load_desktop_install_discovery_fixture_document(&path)
            .map_err(MsiProductInspectionError::Fixture)?;
        return inspect_msi_product_installations_from_fixture(&document, product_id);
    }

    let canonical = canonical_msi_product_code(product_id)
        .ok_or_else(|| MsiProductInspectionError::InvalidProductCode(product_id.to_string()))?;
    let all_users = w!("s-1-1-0");
    let mut installations = Vec::new();
    let mut enumeration_issues = Vec::new();
    let machine_scan = scan_msi_context_records_detailed_filtered(
        MSIINSTALLCONTEXT_MACHINE,
        None,
        Some(&canonical),
    );
    if let Some(status) = machine_scan.error_status {
        enumeration_issues.push(MsiEnumerationIssue {
            context: MsiInstallContext::Machine,
            user_scope: MsiEnumerationUserScope::Machine,
            status,
        });
    }
    push_matching_msi_installations(&machine_scan.records, &canonical, &mut installations);
    for (raw_context, install_context) in [
        (
            MSIINSTALLCONTEXT_USERMANAGED,
            MsiInstallContext::UserManaged,
        ),
        (
            MSIINSTALLCONTEXT_USERUNMANAGED,
            MsiInstallContext::UserUnmanaged,
        ),
    ] {
        let mut all_users_saw_success = false;
        for (user_sid, user_scope) in [
            (Some(all_users), MsiEnumerationUserScope::AllUsers),
            (None, MsiEnumerationUserScope::CurrentUser),
        ] {
            if user_scope == MsiEnumerationUserScope::CurrentUser && all_users_saw_success {
                continue;
            }
            let scan =
                scan_msi_context_records_detailed_filtered(raw_context, user_sid, Some(&canonical));
            if user_scope == MsiEnumerationUserScope::AllUsers && scan.saw_success {
                all_users_saw_success = true;
            }
            if let Some(status) = scan.error_status {
                enumeration_issues.push(MsiEnumerationIssue {
                    context: install_context,
                    user_scope,
                    status,
                });
            }
            push_matching_msi_installations(&scan.records, &canonical, &mut installations);
        }
    }
    sort_msi_installations(&mut installations);
    Ok(MsiProductInstallationInspection {
        installations,
        enumeration_complete: enumeration_issues.is_empty(),
        enumeration_issues,
    })
}

pub fn msi_installation_matches_execution_user(
    installation: &MsiProductInstallationInfo,
    current_user_sid: Option<&str>,
) -> bool {
    match installation.context {
        MsiInstallContext::Machine => true,
        MsiInstallContext::UserManaged | MsiInstallContext::UserUnmanaged => {
            match (installation.owner_sid.as_deref(), current_user_sid) {
                (Some(owner_sid), Some(current_user_sid)) => {
                    owner_sid.eq_ignore_ascii_case(current_user_sid)
                }
                _ => false,
            }
        }
    }
}

pub fn inspect_msi_product_installations_from_fixture(
    document: &DesktopInstallDiscoveryFixture,
    product_id: &str,
) -> Result<MsiProductInstallationInspection, MsiProductInspectionError> {
    let canonical = canonical_msi_product_code(product_id)
        .ok_or_else(|| MsiProductInspectionError::InvalidProductCode(product_id.to_string()))?;
    let mut installations = Vec::new();
    push_matching_msi_installations(&document.source_records, &canonical, &mut installations);
    sort_msi_installations(&mut installations);
    let enumeration_issues = document.msi_enumeration_issues.clone();
    Ok(MsiProductInstallationInspection {
        installations,
        enumeration_complete: enumeration_issues.is_empty(),
        enumeration_issues,
    })
}

#[derive(Clone, Debug, Default, Eq, PartialEq, serde::Serialize)]
pub struct ProgramDetailsMetadata {
    pub registry_key_exists: bool,
    pub registry_read_error: Option<String>,
    pub install_location_exists: Option<bool>,
    pub install_location_is_reparse_point: Option<bool>,
    pub display_icon: Option<String>,
    pub install_date: Option<String>,
    pub install_source: Option<String>,
    pub help_link: Option<String>,
    pub url_info_about: Option<String>,
    pub url_update_info: Option<String>,
    pub modify_path: Option<String>,
    pub comments: Option<String>,
    pub contact: Option<String>,
    pub readme: Option<String>,
    pub no_modify: Option<bool>,
    pub no_repair: Option<bool>,
    pub no_remove: Option<bool>,
    pub windows_installer: Option<bool>,
}

#[derive(Clone, Debug, Default, Eq, PartialEq, serde::Serialize)]
pub struct ProgramInventoryMetadata {
    pub display_icon: Option<String>,
    pub install_date: Option<String>,
    pub website: Option<String>,
    pub update_link: Option<String>,
    pub help_link: Option<String>,
}

/// Narrow metadata read for the live desktop inventory. It deliberately skips
/// install-location probing and fields the inventory view never displays, so
/// startup cost scales only with the values needed to render program rows.
pub fn program_inventory_metadata(entry: &InstallEntry) -> ProgramInventoryMetadata {
    let mut metadata = ProgramInventoryMetadata::default();
    let Some(key_path) = entry
        .registry_key
        .as_deref()
        .filter(|value| !value.is_empty())
    else {
        return metadata;
    };
    let view = entry.registry_view.clone().unwrap_or(RegistryView::X64);
    if let Ok(key) = open_registry_path(&view, key_path) {
        metadata.display_icon = optional_string(&key, "DisplayIcon");
        metadata.install_date = optional_string(&key, "InstallDate");
        metadata.website = optional_string(&key, "URLInfoAbout");
        metadata.update_link = optional_string(&key, "URLUpdateInfo");
        metadata.help_link = optional_string(&key, "HelpLink");
    }
    metadata
}

pub fn program_details_metadata(entry: &InstallEntry) -> ProgramDetailsMetadata {
    let mut metadata = ProgramDetailsMetadata::default();
    if let Some(location) = entry
        .install_location
        .as_deref()
        .filter(|value| !value.is_empty())
    {
        match std::fs::symlink_metadata(location) {
            Ok(location_metadata) => {
                metadata.install_location_exists = Some(location_metadata.is_dir());
                metadata.install_location_is_reparse_point =
                    Some(search_location_is_reparse_point(&location_metadata));
            }
            Err(_) => {
                metadata.install_location_exists = Some(false);
                metadata.install_location_is_reparse_point = None;
            }
        }
    }
    let Some(key_path) = entry
        .registry_key
        .as_deref()
        .filter(|value| !value.is_empty())
    else {
        return metadata;
    };
    let view = entry.registry_view.clone().unwrap_or(RegistryView::X64);
    match open_registry_path(&view, key_path) {
        Ok(key) => {
            metadata.registry_key_exists = true;
            metadata.display_icon = optional_string(&key, "DisplayIcon");
            metadata.install_date = optional_string(&key, "InstallDate");
            metadata.install_source = optional_string(&key, "InstallSource");
            metadata.help_link = optional_string(&key, "HelpLink");
            metadata.url_info_about = optional_string(&key, "URLInfoAbout");
            metadata.url_update_info = optional_string(&key, "URLUpdateInfo");
            metadata.modify_path = optional_string(&key, "ModifyPath");
            metadata.comments = optional_string(&key, "Comments");
            metadata.contact = optional_string(&key, "Contact");
            metadata.readme = optional_string(&key, "Readme");
            metadata.no_modify = key.get_u32("NoModify").ok().map(|value| value != 0);
            metadata.no_repair = key.get_u32("NoRepair").ok().map(|value| value != 0);
            metadata.no_remove = key.get_u32("NoRemove").ok().map(|value| value != 0);
            metadata.windows_installer =
                key.get_u32("WindowsInstaller").ok().map(|value| value != 0);
        }
        Err(error) => {
            metadata.registry_key_exists = false;
            metadata.registry_read_error = Some(error);
        }
    }
    metadata
}

pub fn finalize_desktop_install_entries(mut entries: Vec<InstallEntry>) -> Vec<InstallEntry> {
    dedupe_entries(&mut entries);
    // Cache the lowercase display names instead of lowercasing both sides on
    // every comparison. The tuple preserves the exact previous ordering.
    entries.sort_by_cached_key(|entry| {
        (
            entry.display_name.to_lowercase(),
            entry.version.clone(),
            entry.stable_id.clone(),
        )
    });
    entries
}

#[derive(Clone, Debug, Eq, Hash, PartialEq)]
enum DedupeBucketKey {
    Product {
        product_id: String,
        owner_sid: Option<String>,
        account_scope: u8,
    },
    Metadata {
        display_name: String,
        version: Option<String>,
        install_location: Option<String>,
        owner_sid: Option<String>,
        account_scope: u8,
    },
}

fn account_scope_rank(scope: &AccountScope) -> u8 {
    match scope {
        AccountScope::CurrentUser => 0,
        AccountScope::AllUsers => 1,
        AccountScope::Machine => 2,
    }
}

fn dedupe_bucket_key(entry: &InstallEntry) -> DedupeBucketKey {
    let account_scope = account_scope_rank(&entry.account_scope);
    match entry.product_id.as_deref() {
        Some(product_id) => DedupeBucketKey::Product {
            product_id: product_id.to_ascii_lowercase(),
            owner_sid: entry.owner_sid.clone(),
            account_scope,
        },
        None => DedupeBucketKey::Metadata {
            display_name: entry.display_name.to_ascii_lowercase(),
            version: entry.version.clone(),
            install_location: entry.install_location.clone(),
            owner_sid: entry.owner_sid.clone(),
            account_scope,
        },
    }
}

fn dedupe_entries(entries: &mut Vec<InstallEntry>) {
    let mut unique = Vec::<InstallEntry>::new();
    let mut buckets =
        std::collections::HashMap::<DedupeBucketKey, std::collections::BTreeSet<usize>>::new();
    for entry in entries.drain(..) {
        let bucket = dedupe_bucket_key(&entry);
        // Only records in the same bucket can satisfy same_install_record; the
        // ordered index set keeps the first-match order identical to a linear
        // scan while avoiding comparisons against unrelated inventory rows.
        let matching_index = buckets.get(&bucket).and_then(|indices| {
            indices
                .iter()
                .copied()
                .find(|index| same_install_record(&unique[*index], &entry))
        });
        if let Some(index) = matching_index {
            let previous_bucket = dedupe_bucket_key(&unique[index]);
            merge_install_record(&mut unique[index], entry);
            let next_bucket = dedupe_bucket_key(&unique[index]);
            if previous_bucket != next_bucket {
                let empty = buckets.get_mut(&previous_bucket).is_some_and(|indices| {
                    indices.remove(&index);
                    indices.is_empty()
                });
                if empty {
                    buckets.remove(&previous_bucket);
                }
                buckets.entry(next_bucket).or_default().insert(index);
            }
        } else {
            let index = unique.len();
            unique.push(entry);
            buckets.entry(bucket).or_default().insert(index);
        }
    }
    *entries = unique;
}

fn same_install_record(left: &InstallEntry, right: &InstallEntry) -> bool {
    // Distinct uninstall keys are separate installations even when their
    // display metadata is identical. The HKLM registry views are separate
    // redirected branches, so cross-view HKLM observations are architecture
    // evidence rather than duplicates unless strong MSI product identity
    // matches; shared HKCU registrations may also merge across views.
    let distinct_keys = matches!(
        (&left.registry_key, &right.registry_key),
        (Some(left_key), Some(right_key)) if !left_key.eq_ignore_ascii_case(right_key)
    );
    if distinct_keys {
        return false;
    }
    let same_product = match (&left.product_id, &right.product_id) {
        (Some(left), Some(right)) => left.eq_ignore_ascii_case(right),
        _ => false,
    };
    let cross_view_machine_registrations = matches!(
        (
            &left.registry_key,
            &right.registry_key,
            &left.registry_view,
            &right.registry_view
        ),
        (Some(_), Some(_), Some(left_view), Some(right_view)) if left_view != right_view
    ) && left.account_scope == AccountScope::Machine
        && right.account_scope == AccountScope::Machine;
    if cross_view_machine_registrations && !same_product {
        return false;
    }
    if same_product {
        return left.owner_sid == right.owner_sid && left.account_scope == right.account_scope;
    }
    left.display_name.eq_ignore_ascii_case(&right.display_name)
        && left.version == right.version
        && left.product_id == right.product_id
        && left.owner_sid == right.owner_sid
        && left.account_scope == right.account_scope
        && left.install_location == right.install_location
}

fn merge_install_record(existing: &mut InstallEntry, incoming: InstallEntry) {
    fn fill<T>(target: &mut Option<T>, incoming: Option<T>) {
        if target.is_none() {
            *target = incoming;
        }
    }

    fill(&mut existing.version, incoming.version);
    fill(&mut existing.publisher, incoming.publisher);
    fill(&mut existing.install_location, incoming.install_location);
    fill(&mut existing.uninstall_command, incoming.uninstall_command);
    fill(
        &mut existing.quiet_uninstall_command,
        incoming.quiet_uninstall_command,
    );
    fill(&mut existing.registry_key, incoming.registry_key);
    fill(&mut existing.product_id, incoming.product_id);
    fill(&mut existing.owner_sid, incoming.owner_sid);
    fill(&mut existing.registry_view, incoming.registry_view);
    fill(&mut existing.size_bytes, incoming.size_bytes);
    if existing.kind == InstallKind::Unknown {
        existing.kind = incoming.kind;
    }
    existing.system_component |= incoming.system_component;
    existing.hidden |= incoming.hidden;
    if let Some(product_id) = existing.product_id.as_deref() {
        existing.stable_id = stable_install_id(
            Some(product_id),
            existing.owner_sid.as_deref(),
            &existing.account_scope,
            &existing.stable_id,
        );
    }
}

pub const SHELL_INTEGRATION_VERB: &str = "WCleaner.ForcedScan";
pub const SHELL_INTEGRATION_CLASSES: [&str; 2] = ["*", "Directory"];
pub const SHELL_INTEGRATION_MONITOR_VERB: &str = "WCleaner.MonitorInstaller";
pub const SHELL_INTEGRATION_MONITOR_CLASSES: [&str; 1] = ["exefile"];

#[derive(Clone, Debug, Eq, PartialEq, serde::Serialize)]
pub struct ShellVerbState {
    pub target_class: String,
    pub verb_key_path: String,
    pub present: bool,
    pub mui_verb: Option<String>,
    pub command: Option<String>,
    pub owned_by_wcleaner: bool,
    pub matches_current_exe: bool,
}

fn shell_verb_key_path(target_class: &str, verb: &str) -> String {
    format!(r"HKCU\Software\Classes\{}\shell\{}", target_class, verb)
}

struct ShellVerbDefinition {
    target_class: &'static str,
    verb: &'static str,
    mui_verb: &'static str,
    command_line: String,
}

fn shell_verb_definitions(cli_exe: &std::path::Path) -> Vec<ShellVerbDefinition> {
    let mut definitions = Vec::new();
    for target_class in SHELL_INTEGRATION_CLASSES {
        definitions.push(ShellVerbDefinition {
            target_class,
            verb: SHELL_INTEGRATION_VERB,
            mui_verb: "Analyze with WCleaner",
            command_line: shell_verb_command_line(cli_exe),
        });
    }
    for target_class in SHELL_INTEGRATION_MONITOR_CLASSES {
        definitions.push(ShellVerbDefinition {
            target_class,
            verb: SHELL_INTEGRATION_MONITOR_VERB,
            mui_verb: "Monitor installation with WCleaner",
            command_line: shell_monitor_command_line(cli_exe),
        });
    }
    definitions
}

fn open_hkcu_key_read(relative: &str) -> Result<Option<Key>, String> {
    let mut options = CURRENT_USER.options();
    options.read();
    match options.open(relative) {
        Ok(key) => Ok(Some(key)),
        Err(error) => {
            if registry_error_is_not_found(&error) {
                Ok(None)
            } else {
                Err(error.to_string())
            }
        }
    }
}

fn shell_verb_state(
    target_class: &str,
    verb: &str,
    cli_exe: &std::path::Path,
) -> Result<ShellVerbState, String> {
    let key_path = shell_verb_key_path(target_class, verb);
    let relative = key_path
        .strip_prefix(r"HKCU\")
        .ok_or_else(|| "internal verb path error".to_string())?
        .replace('/', "\\");
    let verb_key = open_hkcu_key_read(&relative)?;
    let Some(verb_key) = verb_key else {
        return Ok(ShellVerbState {
            target_class: target_class.to_string(),
            verb_key_path: key_path,
            present: false,
            mui_verb: None,
            command: None,
            owned_by_wcleaner: false,
            matches_current_exe: false,
        });
    };
    let mui_verb = verb_key.get_string("MUIVerb").ok();
    let command_relative = format!(r"{}\command", relative);
    let command = open_hkcu_key_read(&command_relative)?
        .and_then(|command_key| command_key.get_string("").ok());
    let owned_by_wcleaner = command
        .as_deref()
        .map(|command| command.to_ascii_lowercase().contains("wcleaner-cli"))
        .unwrap_or(false);
    let expected_prefix = format!("\"{}\"", cli_exe.display()).to_ascii_lowercase();
    let matches_current_exe = command
        .as_deref()
        .map(|command| command.to_ascii_lowercase().starts_with(&expected_prefix))
        .unwrap_or(false);
    Ok(ShellVerbState {
        target_class: target_class.to_string(),
        verb_key_path: key_path,
        present: true,
        mui_verb,
        command,
        owned_by_wcleaner,
        matches_current_exe,
    })
}

pub fn shell_integration_status(cli_exe: &std::path::Path) -> Result<Vec<ShellVerbState>, String> {
    shell_verb_definitions(cli_exe)
        .iter()
        .map(|definition| shell_verb_state(definition.target_class, definition.verb, cli_exe))
        .collect()
}

/// True only when a WCleaner verb key still has exactly the shape this
/// integration writes: MUIVerb/Icon values plus one command subkey whose only
/// value is the default command. Anything else is foreign data inside the
/// verb key. Registration must not overwrite it and removal must not delete it
/// recursively merely because the verb name belongs to WCleaner.
fn shell_verb_key_has_exact_wcleaner_shape(verb_key: &Key) -> Result<bool, String> {
    for (name, _) in verb_key.values().map_err(|error| error.to_string())? {
        if !name.eq_ignore_ascii_case("MUIVerb") && !name.eq_ignore_ascii_case("Icon") {
            return Ok(false);
        }
    }
    let subkeys = verb_key
        .keys()
        .map_err(|error| error.to_string())?
        .collect::<Vec<_>>();
    if subkeys.len() != 1 || !subkeys[0].eq_ignore_ascii_case("command") {
        return Ok(false);
    }
    let command_key = verb_key
        .open(&subkeys[0])
        .map_err(|error| error.to_string())?;
    for (name, _) in command_key.values().map_err(|error| error.to_string())? {
        if !name.is_empty() {
            return Ok(false);
        }
    }
    Ok(command_key
        .keys()
        .map_err(|error| error.to_string())?
        .next()
        .is_none())
}

fn shell_verb_path_has_exact_wcleaner_shape(verb_key_path: &str) -> Result<bool, String> {
    let relative = verb_key_path
        .strip_prefix(r"HKCU\")
        .ok_or_else(|| "internal verb path error".to_string())?
        .replace('/', "\\");
    let Some(verb_key) = open_hkcu_key_read(&relative)? else {
        return Ok(true);
    };
    shell_verb_key_has_exact_wcleaner_shape(&verb_key)
}

fn shell_verb_foreign_contents_error(verb_key_path: &str) -> String {
    format!(
        "{verb_key_path} contains values or subkeys outside WCleaner's registered shape; refusing to overwrite or recursively remove foreign shell data"
    )
}

pub fn validate_shell_integration_exe(cli_exe: &std::path::Path) -> Result<(), String> {
    if !cli_exe.is_absolute() {
        return Err("wcleaner-cli path must be absolute for shell verbs".into());
    }
    let text = cli_exe.display().to_string();
    if text.len() > 512 || text.chars().any(|character| character.is_control()) {
        return Err("wcleaner-cli path is not a plausible executable path".into());
    }
    if !text.to_ascii_lowercase().ends_with("wcleaner-cli.exe") {
        return Err("shell verbs must point at wcleaner-cli.exe".into());
    }
    if !cli_exe.is_file() {
        return Err("wcleaner-cli.exe does not exist at the requested path".into());
    }
    Ok(())
}

pub fn shell_verb_command_line(cli_exe: &std::path::Path) -> String {
    format!(
        "\"{}\" uninstall forced-scan --path \"%1\"",
        cli_exe.display()
    )
}

pub fn shell_monitor_command_line(cli_exe: &std::path::Path) -> String {
    format!(
        "\"{}\" trace monitor-installer --installer \"%1\"",
        cli_exe.display()
    )
}

fn create_hkcu_key(relative: &str) -> Result<Key, String> {
    let mut options = CURRENT_USER.options();
    options.read().write().create();
    options.open(relative).map_err(|error| error.to_string())
}

pub fn register_shell_integration(
    cli_exe: &std::path::Path,
) -> Result<Vec<ShellVerbState>, String> {
    validate_shell_integration_exe(cli_exe)?;
    let definitions = shell_verb_definitions(cli_exe);
    let prior = shell_integration_status(cli_exe)?;
    for state in &prior {
        if state.present && !state.owned_by_wcleaner {
            return Err(format!(
                "{} already exists and is not owned by WCleaner; registration refused",
                state.verb_key_path
            ));
        }
        if state.present && !shell_verb_path_has_exact_wcleaner_shape(&state.verb_key_path)? {
            return Err(shell_verb_foreign_contents_error(&state.verb_key_path));
        }
    }
    for definition in &definitions {
        let key_path = shell_verb_key_path(definition.target_class, definition.verb);
        let relative = key_path
            .strip_prefix(r"HKCU\")
            .ok_or_else(|| "internal verb path error".to_string())?
            .replace('/', "\\");
        let verb_key = create_hkcu_key(&relative)?;
        verb_key
            .set_bytes(
                "MUIVerb",
                windows_registry::Type::String,
                &registry_string_bytes(definition.mui_verb),
            )
            .map_err(|error| error.to_string())?;
        verb_key
            .set_bytes(
                "Icon",
                windows_registry::Type::String,
                &registry_string_bytes(&format!("\"{}\",0", cli_exe.display())),
            )
            .map_err(|error| error.to_string())?;
        let command_key = create_hkcu_key(&format!(r"{}\command", relative))?;
        command_key
            .set_bytes(
                "",
                windows_registry::Type::String,
                &registry_string_bytes(&definition.command_line),
            )
            .map_err(|error| error.to_string())?;
    }
    let after = shell_integration_status(cli_exe)?;
    for state in &after {
        if !state.present || !state.owned_by_wcleaner || !state.matches_current_exe {
            return Err(format!(
                "post-registration verification failed for {}",
                state.verb_key_path
            ));
        }
    }
    Ok(after)
}

pub fn remove_shell_integration(cli_exe: &std::path::Path) -> Result<Vec<ShellVerbState>, String> {
    let prior = shell_integration_status(cli_exe)?;
    for state in &prior {
        if state.present && !state.owned_by_wcleaner {
            return Err(format!(
                "{} is not owned by WCleaner; removal refused",
                state.verb_key_path
            ));
        }
        if state.present && !shell_verb_path_has_exact_wcleaner_shape(&state.verb_key_path)? {
            return Err(shell_verb_foreign_contents_error(&state.verb_key_path));
        }
    }
    for definition in shell_verb_definitions(cli_exe) {
        let key_path = shell_verb_key_path(definition.target_class, definition.verb);
        delete_registry_key(&RegistryView::X64, &key_path).map_err(|error| error.to_string())?;
    }
    let after = shell_integration_status(cli_exe)?;
    for state in &after {
        if state.present {
            return Err(format!(
                "post-removal verification failed for {}",
                state.verb_key_path
            ));
        }
    }
    Ok(after)
}

pub struct WindowsRegistryProvider;

fn registry_key_value_counts(
    hkey: windows_sys::Win32::System::Registry::HKEY,
) -> Result<(u32, u32), String> {
    let mut value_count = 0u32;
    let mut max_name_len = 0u32;
    // SAFETY: `hkey` is an open key owned by the caller. Optional output
    // pointers are null; the two non-null pointers are valid writable `u32`s
    // for the duration of the call.
    let status = unsafe {
        windows_sys::Win32::System::Registry::RegQueryInfoKeyW(
            hkey,
            std::ptr::null_mut(),
            std::ptr::null_mut(),
            std::ptr::null(),
            std::ptr::null_mut(),
            std::ptr::null_mut(),
            std::ptr::null_mut(),
            &mut value_count,
            &mut max_name_len,
            std::ptr::null_mut(),
            std::ptr::null_mut(),
            std::ptr::null_mut(),
        )
    };
    if status != 0 {
        return Err(std::io::Error::from_raw_os_error(status as i32).to_string());
    }
    Ok((value_count, max_name_len))
}

fn decode_registry_value_text(value_type: u32, data: &[u8]) -> String {
    use windows_sys::Win32::System::Registry::{REG_EXPAND_SZ, REG_SZ};

    if matches!(value_type, REG_SZ | REG_EXPAND_SZ) && data.len().is_multiple_of(2) {
        let mut units = data
            .as_chunks::<2>()
            .0
            .iter()
            .map(|chunk| u16::from_le_bytes(*chunk))
            .collect::<Vec<_>>();
        while units.last() == Some(&0) {
            units.pop();
        }
        if let Ok(text) = String::from_utf16(&units) {
            return text;
        }
    }
    data.iter().map(|byte| format!("{byte:02x}")).collect()
}

fn collect_registry_scan_values(key: &Key) -> Result<Vec<(String, String)>, String> {
    let values = key.values().map_err(|error| error.to_string())?;
    Ok(values
        .map(|(name, value)| {
            let text = String::try_from(value.clone())
                .unwrap_or_else(|_| wcleaner_core::hex_lower(value.as_ref()));
            (name, text)
        })
        .collect())
}

impl wcleaner_scanner::RegistryProvider for WindowsRegistryProvider {
    fn subkeys(&self, view: &RegistryView, key_path: &str) -> Result<Vec<String>, String> {
        let key = open_registry_scan_path(view, key_path)?;
        key.keys()
            .map(|keys| keys.collect())
            .map_err(|error| error.to_string())
    }

    fn values(&self, view: &RegistryView, key_path: &str) -> Result<Vec<(String, String)>, String> {
        let key = open_registry_scan_path(view, key_path)?;
        collect_registry_scan_values(&key)
    }

    fn key_contents(
        &self,
        view: &RegistryView,
        key_path: &str,
    ) -> wcleaner_scanner::RegistryKeyContents {
        let key = match open_registry_scan_path(view, key_path) {
            Ok(key) => key,
            Err(error) => return (Err(error.clone()), Err(error)),
        };
        let subkeys = key
            .keys()
            .map(|keys| keys.collect())
            .map_err(|error| error.to_string());
        let values = collect_registry_scan_values(&key);
        (subkeys, values)
    }

    fn values_readable(&self, view: &RegistryView, key_path: &str) -> Result<(), String> {
        let key = open_registry_scan_path(view, key_path)?;
        // Querying key metadata requires KEY_QUERY_VALUE without allocating
        // buffers sized to the largest value. Non-shared scan branches only
        // need this readability evidence; they never match value data.
        registry_key_value_counts(key.as_raw()).map(|_| ())
    }

    fn visit_values(
        &self,
        view: &RegistryView,
        key_path: &str,
        max_values: usize,
        max_bytes: usize,
        cancel: Option<&std::sync::atomic::AtomicBool>,
        visit: &mut dyn FnMut(&str, &str),
    ) -> Result<wcleaner_scanner::RegistryValueVisit, String> {
        use std::sync::atomic::Ordering;
        use wcleaner_scanner::RegistryValueVisit;
        use windows_sys::Win32::System::Registry::{RegEnumValueW, RegQueryValueExW};

        let key = open_registry_scan_path(view, key_path)?;
        let hkey = key.as_raw();
        let (value_count, max_name_len) = registry_key_value_counts(hkey)?;
        if value_count == 0 {
            return Ok(RegistryValueVisit::Complete);
        }
        let mut name_buffer = vec![0u16; (max_name_len as usize).saturating_add(1)];
        let mut total_bytes = 0usize;
        for index in 0..value_count {
            if cancel.is_some_and(|cancel| cancel.load(Ordering::Acquire)) {
                return Ok(RegistryValueVisit::Cancelled);
            }
            if index as usize >= max_values {
                return Ok(RegistryValueVisit::Truncated);
            }
            let mut name_len = name_buffer.len() as u32;
            let mut value_type = 0u32;
            // SAFETY: `hkey` is open; `name_buffer` is writable with capacity
            // reported by RegQueryInfoKeyW + 1; data pointers are null so the
            // call only populates the value name and type.
            let status = unsafe {
                RegEnumValueW(
                    hkey,
                    index,
                    name_buffer.as_mut_ptr(),
                    &mut name_len,
                    std::ptr::null(),
                    &mut value_type,
                    std::ptr::null_mut(),
                    std::ptr::null_mut(),
                )
            };
            if status != 0 {
                return Err(std::io::Error::from_raw_os_error(status as i32).to_string());
            }
            if (name_len as usize) >= name_buffer.len() {
                return Err("registry value name exceeded its reported bound".into());
            }
            name_buffer[name_len as usize] = 0;
            let name = String::from_utf16_lossy(&name_buffer[..name_len as usize]);
            let mut data_len = 0u32;
            // SAFETY: the name is null-terminated in `name_buffer`; a null
            // data pointer asks for the required byte count without writing.
            let status = unsafe {
                RegQueryValueExW(
                    hkey,
                    name_buffer.as_ptr(),
                    std::ptr::null(),
                    &mut value_type,
                    std::ptr::null_mut(),
                    &mut data_len,
                )
            };
            if status != 0 {
                return Err(std::io::Error::from_raw_os_error(status as i32).to_string());
            }
            let entry_bytes = name.len().saturating_add(data_len as usize);
            if total_bytes.saturating_add(entry_bytes) > max_bytes {
                return Ok(RegistryValueVisit::Truncated);
            }
            let mut data = vec![0u8; data_len as usize];
            let mut actual_len = data_len;
            // SAFETY: `data` is writable for `actual_len` bytes; the pointer is
            // null only when the value has zero bytes.
            let status = unsafe {
                RegQueryValueExW(
                    hkey,
                    name_buffer.as_ptr(),
                    std::ptr::null(),
                    &mut value_type,
                    if data.is_empty() {
                        std::ptr::null_mut()
                    } else {
                        data.as_mut_ptr()
                    },
                    &mut actual_len,
                )
            };
            if status != 0 {
                return Err(std::io::Error::from_raw_os_error(status as i32).to_string());
            }
            if actual_len as usize > data.len() {
                return Err("registry value grew beyond its reported byte count".into());
            }
            data.truncate(actual_len as usize);
            total_bytes = total_bytes.saturating_add(entry_bytes);
            let text = decode_registry_value_text(value_type, &data);
            visit(&name, &text);
        }
        if cancel.is_some_and(|cancel| cancel.load(Ordering::Acquire)) {
            return Ok(RegistryValueVisit::Cancelled);
        }
        Ok(RegistryValueVisit::Complete)
    }
}

pub fn registry_subkey_names_if_present(
    view: &RegistryView,
    key_path: &str,
) -> Result<Option<Vec<String>>, String> {
    let key = match open_registry_path_raw(view, key_path, false) {
        Ok(key) => key,
        Err(error) if registry_error_is_not_found(&error) => return Ok(None),
        Err(error) => return Err(error.to_string()),
    };
    key.keys()
        .map(|keys| keys.collect())
        .map(Some)
        .map_err(|error| error.to_string())
}

pub fn registry_value_names_if_present(
    view: &RegistryView,
    key_path: &str,
) -> Result<Option<Vec<String>>, String> {
    let key = match open_registry_path_raw(view, key_path, false) {
        Ok(key) => key,
        Err(error) if registry_error_is_not_found(&error) => return Ok(None),
        Err(error) => return Err(error.to_string()),
    };
    let values = key.values().map_err(|error| error.to_string())?;
    Ok(Some(values.map(|(name, _)| name).collect()))
}

pub struct RegistryKeyContents {
    pub values: Result<Vec<String>, String>,
    pub subkeys: Result<Vec<String>, String>,
}

/// Read value names and subkey names with a single registry key open.
pub fn registry_key_contents_if_present(
    view: &RegistryView,
    key_path: &str,
) -> Result<Option<RegistryKeyContents>, String> {
    let key = match open_registry_path_raw(view, key_path, false) {
        Ok(key) => key,
        Err(error) if registry_error_is_not_found(&error) => return Ok(None),
        Err(error) => return Err(error.to_string()),
    };
    let subkeys = key
        .keys()
        .map(|keys| keys.collect())
        .map_err(|error| error.to_string());
    let values = key
        .values()
        .map(|values| values.map(|(name, _)| name).collect())
        .map_err(|error| error.to_string());
    Ok(Some(RegistryKeyContents { values, subkeys }))
}

pub fn registry_string_value_if_present(
    view: &RegistryView,
    key_path: &str,
    value_name: &str,
) -> Result<Option<String>, String> {
    let key = match open_registry_path_raw(view, key_path, false) {
        Ok(key) => key,
        Err(error) if registry_error_is_not_found(&error) => return Ok(None),
        Err(error) => return Err(error.to_string()),
    };
    let value = match key.get_value(value_name) {
        Ok(value) => value,
        Err(error) if registry_error_is_not_found(&error) => return Ok(None),
        Err(error) => return Err(error.to_string()),
    };
    String::try_from(value)
        .map(Some)
        .map_err(|error| format!("registry value is not a string: {error}"))
}

fn open_registry_scan_path(view: &RegistryView, key_path: &str) -> Result<Key, String> {
    let normalized = key_path.replace('/', "\\").to_ascii_lowercase();
    let (root, relative) = if let Some(relative) = normalized
        .strip_prefix("hkey_local_machine\\")
        .or_else(|| normalized.strip_prefix("hklm\\"))
    {
        (LOCAL_MACHINE, relative)
    } else if let Some(relative) = normalized
        .strip_prefix("hkey_current_user\\")
        .or_else(|| normalized.strip_prefix("hkcu\\"))
    {
        (CURRENT_USER, relative)
    } else if let Some(relative) = normalized
        .strip_prefix("hkey_users\\")
        .or_else(|| normalized.strip_prefix("hku\\"))
    {
        if relative.split('\\').filter(|part| !part.is_empty()).count() < 2 {
            return Err("explicit user-hive scan path must include a key below HKU\\<SID>".into());
        }
        (USERS, relative)
    } else {
        return Err(
            "registry scan path must start with HKLM/HKEY_LOCAL_MACHINE, HKCU/HKEY_CURRENT_USER, or an explicitly opted-in loaded user hive under HKU/HKEY_USERS"
                .into(),
        );
    };
    let mut options = root.options();
    options.read();
    match view {
        RegistryView::X64 => options.wow64_64(),
        RegistryView::X86 => options.wow64_32(),
    };
    options.open(relative).map_err(|error| error.to_string())
}

fn open_registry_path(view: &RegistryView, key_path: &str) -> Result<Key, String> {
    let normalized = key_path
        .replace('/', "\\")
        .to_ascii_lowercase()
        .replacen("hkey_local_machine\\", "hklm\\", 1)
        .replacen("hkey_current_user\\", "hkcu\\", 1);
    let (root, relative) = if let Some(relative) = normalized.strip_prefix("hklm\\") {
        (LOCAL_MACHINE, relative)
    } else if let Some(relative) = normalized.strip_prefix("hkcu\\") {
        (CURRENT_USER, relative)
    } else {
        return Err(
            "registry path must start with HKLM/HKEY_LOCAL_MACHINE or HKCU/HKEY_CURRENT_USER"
                .into(),
        );
    };
    let mut options = root.options();
    options.read();
    match view {
        RegistryView::X64 => options.wow64_64(),
        RegistryView::X86 => options.wow64_32(),
    };
    options.open(relative).map_err(|error| error.to_string())
}

#[derive(Clone, Debug, Eq, PartialEq, serde::Serialize)]
pub struct HunterInstallMatch {
    pub stable_id: String,
    pub display_name: String,
    pub install_location: String,
}

#[derive(Clone, Copy, Debug, Eq, PartialEq, serde::Serialize)]
#[serde(rename_all = "snake_case")]
pub enum HunterTargetKind {
    Window,
    DesktopShortcut,
    TrayIcon,
    DroppedFile,
}

#[derive(Clone, Copy, Debug, Eq, PartialEq, serde::Serialize)]
#[serde(rename_all = "snake_case")]
pub enum HunterResolutionState {
    Unresolved,
    Matched,
    Ambiguous,
}

/// Identity for a filesystem-backed hunter target (a desktop shortcut or a
/// dropped file). The label and source path are display evidence only;
/// product identity is derived exclusively from `target_path` matched against
/// inventory install locations. All candidate matches are retained in
/// deepest-first order so ambiguity is visible rather than guessed away.
#[derive(Clone, Debug, Eq, PartialEq, serde::Serialize)]
pub struct HunterPathIdentity {
    pub target_kind: HunterTargetKind,
    pub display_label: String,
    pub source_path: String,
    pub target_path: String,
    /// The full shortcut evidence when the source was a `.lnk`: arguments and
    /// working directory are display/audit evidence only — identity still
    /// derives exclusively from `target_path`.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub shortcut: Option<ResolvedShortcut>,
    pub install_matches: Vec<HunterInstallMatch>,
    pub resolution_state: HunterResolutionState,
    pub ambiguous: bool,
}

/// Point resolution is deliberately tri-state: no target, a live process
/// target (a window or tray icon), or a filesystem target (a desktop
/// shortcut). Unsupported shell layouts return an honest unresolved target
/// instead of falling through to Explorer or guessing from a visible label.
#[derive(Clone, Debug, Eq, PartialEq)]
pub enum HunterPointTarget {
    Process(HunterWindowIdentity),
    Path(HunterPathIdentity),
    Unresolved { reason: String },
}

#[derive(Clone, Debug, Eq, PartialEq, serde::Serialize)]
pub struct HunterWindowIdentity {
    pub hwnd: isize,
    pub title: String,
    pub target_kind: HunterTargetKind,
    pub process_id: u32,
    pub process_path: Option<String>,
    /// Process creation time as a Windows filetime: the second half of the
    /// termination identity proof. A pid recycled even by the same image can
    /// never carry the same creation time, so close actions keyed on both
    /// values cannot terminate the wrong process.
    pub creation_filetime: Option<u64>,
    pub install_matches: Vec<HunterInstallMatch>,
    pub ambiguous: bool,
}

struct RawHunterWindow {
    hwnd: isize,
    title: String,
    process_id: u32,
}

/// Best-effort bounded window text for display evidence. A title is never
/// identity evidence, so a hung or slow target must not be allowed to wedge
/// inventory enumeration or picker resolution behind the synchronous
/// `GetWindowTextW` cross-process contract.
fn window_text_bounded(hwnd: windows_sys::Win32::Foundation::HWND) -> String {
    use windows_sys::Win32::UI::WindowsAndMessaging::{
        SMTO_ABORTIFHUNG, SendMessageTimeoutW, WM_GETTEXT,
    };

    const WINDOW_TEXT_CAPACITY: usize = 512;
    const WINDOW_TEXT_TIMEOUT_MS: u32 = 250;

    let mut buffer = [0u16; WINDOW_TEXT_CAPACITY];
    let mut message_result = 0usize;
    // SAFETY: the output pointer and result pointer reference live stack
    // storage for the bounded synchronous call. WM_GETTEXT is a system
    // message whose text payload Windows marshals across processes; failure
    // or timeout leaves an empty title rather than partial identity evidence.
    let completed = unsafe {
        SendMessageTimeoutW(
            hwnd,
            WM_GETTEXT,
            buffer.len(),
            buffer.as_mut_ptr() as isize,
            SMTO_ABORTIFHUNG,
            WINDOW_TEXT_TIMEOUT_MS,
            &mut message_result,
        )
    };
    if completed == 0 {
        return String::new();
    }
    let copied = message_result.min(WINDOW_TEXT_CAPACITY.saturating_sub(1));
    String::from_utf16_lossy(&buffer[..copied])
}

unsafe extern "system" fn enum_hunter_windows(
    hwnd: windows_sys::Win32::Foundation::HWND,
    state: windows_sys::Win32::Foundation::LPARAM,
) -> i32 {
    // SAFETY: `state` is the live `Vec<RawHunterWindow>` passed by the synchronous
    // `EnumWindows` caller below, and the callback does not outlive that call.
    unsafe {
        if windows_sys::Win32::UI::WindowsAndMessaging::IsWindowVisible(hwnd) == 0 {
            return 1;
        }
        let title = window_text_bounded(hwnd);
        if title.is_empty() {
            return 1;
        }
        let mut process_id = 0u32;
        windows_sys::Win32::UI::WindowsAndMessaging::GetWindowThreadProcessId(
            hwnd,
            &mut process_id,
        );
        let windows = state as *mut Vec<RawHunterWindow>;
        if !windows.is_null() {
            (*windows).push(RawHunterWindow {
                hwnd: hwnd as isize,
                title,
                process_id,
            });
        }
        1
    }
}

#[derive(Clone, Debug, Eq, PartialEq, serde::Serialize)]
pub struct ProcessIdentity {
    pub executable_path: String,
    pub creation_filetime: u64,
}

fn filetime_to_u64(value: windows_sys::Win32::Foundation::FILETIME) -> u64 {
    (u64::from(value.dwHighDateTime) << 32) | u64::from(value.dwLowDateTime)
}

fn process_identity_from_handle(
    process: windows_sys::Win32::Foundation::HANDLE,
) -> Option<ProcessIdentity> {
    let mut stack_buffer = [0u16; 1024];
    let mut grown_buffer: Vec<u16> = Vec::new();
    let mut length = stack_buffer.len() as u32;
    let mut creation = windows_sys::Win32::Foundation::FILETIME::default();
    let mut exit = windows_sys::Win32::Foundation::FILETIME::default();
    let mut kernel = windows_sys::Win32::Foundation::FILETIME::default();
    let mut user = windows_sys::Win32::Foundation::FILETIME::default();
    // SAFETY: `process` must be a live process handle with query access. All
    // output buffers and FILETIME values are owned by this stack frame and
    // outlive the synchronous Windows API calls.
    unsafe {
        let mut image_result = windows_sys::Win32::System::Threading::QueryFullProcessImageNameW(
            process,
            0,
            stack_buffer.as_mut_ptr(),
            &mut length,
        );
        if image_result == 0 && length as usize > stack_buffer.len() {
            grown_buffer = vec![0u16; length as usize];
            length = grown_buffer.len() as u32;
            image_result = windows_sys::Win32::System::Threading::QueryFullProcessImageNameW(
                process,
                0,
                grown_buffer.as_mut_ptr(),
                &mut length,
            );
        }
        if image_result == 0 || length == 0 {
            return None;
        }
        let times_result = windows_sys::Win32::System::Threading::GetProcessTimes(
            process,
            &mut creation,
            &mut exit,
            &mut kernel,
            &mut user,
        );
        if times_result == 0 {
            return None;
        }
        let executable_path = if grown_buffer.is_empty() {
            String::from_utf16_lossy(&stack_buffer[..length as usize])
        } else {
            String::from_utf16_lossy(&grown_buffer[..length as usize])
        };
        Some(ProcessIdentity {
            executable_path,
            creation_filetime: filetime_to_u64(creation),
        })
    }
}

pub fn process_is_critical_system(executable_path: &str) -> bool {
    let file_name = std::path::Path::new(executable_path)
        .file_name()
        .map(|name| name.to_string_lossy().to_ascii_lowercase());
    matches!(
        file_name.as_deref(),
        Some(
            "system"
                | "smss.exe"
                | "csrss.exe"
                | "wininit.exe"
                | "winlogon.exe"
                | "services.exe"
                | "lsass.exe"
                | "svchost.exe"
                | "dwm.exe"
        )
    )
}

pub fn process_identity(process_id: u32) -> Option<ProcessIdentity> {
    if process_id == 0 {
        return None;
    }
    // SAFETY: OpenProcess returns an owned handle or null. The handle is
    // closed exactly once before this function returns.
    unsafe {
        let process = windows_sys::Win32::System::Threading::OpenProcess(
            windows_sys::Win32::System::Threading::PROCESS_QUERY_LIMITED_INFORMATION,
            0,
            process_id,
        );
        if process.is_null() {
            return None;
        }
        let identity = process_identity_from_handle(process);
        windows_sys::Win32::Foundation::CloseHandle(process);
        identity
    }
}

/// Apply file timestamps directly as FILETIME ticks. FILETIME covers the
/// full filesystem-representable range (1601 through 30827+); converting
/// through `SystemTime` would silently lose anything outside its nanos-since-
/// epoch window, so restoration must not round-trip through Rust time types.
/// The same handle carries backup semantics, so directories and files share
/// this path.
pub fn set_file_times_filetime(
    path: &str,
    modified_ticks: u64,
    accessed_ticks: u64,
) -> Result<(), String> {
    use windows_sys::Win32::Foundation::CloseHandle;
    use windows_sys::Win32::Foundation::FILETIME;
    use windows_sys::Win32::Storage::FileSystem::{
        CreateFileW, FILE_FLAG_BACKUP_SEMANTICS, FILE_WRITE_ATTRIBUTES, OPEN_EXISTING, SetFileTime,
    };
    let wide = wide_null(path);
    // SAFETY: CreateFileW returns an owned handle or INVALID_HANDLE_VALUE;
    // a valid handle is closed exactly once before return. The FILETIME
    // pointers reference live stack values for the duration of the call.
    unsafe {
        let handle = CreateFileW(
            wide.as_ptr(),
            FILE_WRITE_ATTRIBUTES,
            windows_sys::Win32::Storage::FileSystem::FILE_SHARE_READ
                | windows_sys::Win32::Storage::FileSystem::FILE_SHARE_WRITE
                | windows_sys::Win32::Storage::FileSystem::FILE_SHARE_DELETE,
            std::ptr::null(),
            OPEN_EXISTING,
            FILE_FLAG_BACKUP_SEMANTICS,
            std::ptr::null_mut(),
        );
        if handle == windows_sys::Win32::Foundation::INVALID_HANDLE_VALUE {
            return Err(format!(
                "open for timestamp restoration failed: {}",
                std::io::Error::last_os_error()
            ));
        }
        let split = |ticks: u64| FILETIME {
            dwLowDateTime: (ticks & 0xffff_ffff) as u32,
            dwHighDateTime: (ticks >> 32) as u32,
        };
        let modified = split(modified_ticks);
        let accessed = split(accessed_ticks);
        let ok = SetFileTime(handle, std::ptr::null(), &accessed, &modified);
        let error = if ok == 0 {
            Some(std::io::Error::last_os_error())
        } else {
            None
        };
        CloseHandle(handle);
        match error {
            Some(e) => Err(format!("SetFileTime failed: {e}")),
            None => Ok(()),
        }
    }
}

/// Kernel-owned recovery mutex. Unlike a pid-carrying lock file, ownership is
/// atomic at creation (the kernel admits exactly one creator) and liveness is
/// exact: when the holder process dies, its handle closes and the mutex is
/// released no matter how it died. There is no stale state to reclaim and no
/// window where a contender can misread ownership.
pub struct RecoveryMutex {
    handle: windows_sys::Win32::Foundation::HANDLE,
}

impl RecoveryMutex {
    /// Attempt to acquire the named recovery mutex. Ok(Some) means this
    /// process owns recovery; Ok(None) means another live process holds it.
    pub fn try_acquire(name: &str) -> Result<Option<Self>, String> {
        use windows_sys::Win32::Foundation::{ERROR_ALREADY_EXISTS, GetLastError};
        use windows_sys::Win32::System::Threading::CreateMutexW;
        let wide = wide_null(name);
        // SAFETY: CreateMutexW returns an owned kernel handle or null. When
        // ERROR_ALREADY_EXISTS the returned handle references the existing
        // mutex owned by another process; we close it immediately so ownership
        // never transfers to this process.
        unsafe {
            let handle = CreateMutexW(std::ptr::null(), 0, wide.as_ptr());
            if handle.is_null() {
                return Err(format!(
                    "recovery mutex creation failed: {}",
                    std::io::Error::last_os_error()
                ));
            }
            if GetLastError() == ERROR_ALREADY_EXISTS {
                windows_sys::Win32::Foundation::CloseHandle(handle);
                return Ok(None);
            }
            Ok(Some(Self { handle }))
        }
    }
}

impl Drop for RecoveryMutex {
    fn drop(&mut self) {
        // SAFETY: the handle is owned by this guard and closed exactly once.
        unsafe {
            windows_sys::Win32::Foundation::CloseHandle(self.handle);
        }
    }
}

/// True when the pid refers to a process that has not exited. Opening the
/// handle alone is insufficient — a dead process object persists while any
/// handle references it — so the exit code is authoritative.
pub fn process_is_alive(process_id: u32) -> bool {
    if process_id == 0 {
        return false;
    }
    // SAFETY: OpenProcess returns an owned handle or null. The handle is
    // closed exactly once before this function returns.
    unsafe {
        let process = windows_sys::Win32::System::Threading::OpenProcess(
            windows_sys::Win32::System::Threading::PROCESS_QUERY_LIMITED_INFORMATION,
            0,
            process_id,
        );
        if process.is_null() {
            return false;
        }
        let mut exit_code: u32 = 0;
        let ok = windows_sys::Win32::System::Threading::GetExitCodeProcess(process, &mut exit_code);
        windows_sys::Win32::Foundation::CloseHandle(process);
        const STILL_ACTIVE: u32 = 259;
        ok != 0 && exit_code == STILL_ACTIVE
    }
}

#[derive(Clone, Copy, Debug, Eq, PartialEq, serde::Serialize)]
pub enum ProcessTerminationStatus {
    Terminated,
    AlreadyExited,
}

pub fn terminate_process_if_identity_matches(
    process_id: u32,
    expected_executable_path: &str,
    expected_creation_filetime: u64,
) -> Result<ProcessTerminationStatus, String> {
    if process_id == 0 {
        return Err("process id 0 is not a valid termination target".into());
    }
    if process_is_critical_system(expected_executable_path) {
        return Err("critical Windows process termination is protected".into());
    }
    // SAFETY: OpenProcess returns an owned handle or null. The handle is
    // closed exactly once on every return path after opening. Identity and
    // termination use the same handle so a process identifier cannot be
    // revalidated against one process and then reused to terminate another.
    unsafe {
        let process = windows_sys::Win32::System::Threading::OpenProcess(
            windows_sys::Win32::System::Threading::PROCESS_TERMINATE
                | windows_sys::Win32::System::Threading::PROCESS_QUERY_LIMITED_INFORMATION,
            0,
            process_id,
        );
        if process.is_null() {
            let error = windows_sys::Win32::Foundation::GetLastError();
            if error == windows_sys::Win32::Foundation::ERROR_INVALID_PARAMETER {
                return Ok(ProcessTerminationStatus::AlreadyExited);
            }
            return Err(format!(
                "open termination target failed: {}",
                std::io::Error::from_raw_os_error(error as i32)
            ));
        }
        let result = (|| {
            let mut exit_code = 0u32;
            if windows_sys::Win32::System::Threading::GetExitCodeProcess(process, &mut exit_code)
                == 0
            {
                let error = windows_sys::Win32::Foundation::GetLastError();
                return Err(format!(
                    "termination target exit state unavailable: {}",
                    std::io::Error::from_raw_os_error(error as i32)
                ));
            }
            const STILL_ACTIVE: u32 = 259;
            if exit_code != STILL_ACTIVE {
                return Ok(ProcessTerminationStatus::AlreadyExited);
            }
            let identity = process_identity_from_handle(process)
                .ok_or_else(|| "termination target identity unavailable".to_string())?;
            if normalized_location(&identity.executable_path)
                != normalized_location(expected_executable_path)
                || identity.creation_filetime != expected_creation_filetime
            {
                return Err(
                    "termination target identity changed since approval; refusing to terminate"
                        .to_string(),
                );
            }
            if windows_sys::Win32::System::Threading::TerminateProcess(process, 1) == 0 {
                let error = windows_sys::Win32::Foundation::GetLastError();
                return Err(format!(
                    "process termination failed: {}",
                    std::io::Error::from_raw_os_error(error as i32)
                ));
            }
            Ok(ProcessTerminationStatus::Terminated)
        })();
        windows_sys::Win32::Foundation::CloseHandle(process);
        result
    }
}

fn hunter_process_path(process_id: u32) -> Option<String> {
    process_identity(process_id).map(|identity| identity.executable_path)
}

fn normalized_location(path: &str) -> String {
    wcleaner_core::normalize_path(path)
}

fn normalized_hunter_namespace(path: &str) -> String {
    let normalized = normalized_location(path);
    if let Some(rest) = normalized.strip_prefix(r"\\?\unc\") {
        format!(r"\\{rest}")
    } else if let Some(rest) = normalized.strip_prefix(r"\\?\") {
        rest.to_string()
    } else {
        normalized
    }
}

/// Normalize the spelling of a filesystem path for hunter identity matching.
/// Windows can spell one namespace object through an 8.3 short alias (for
/// example `%TEMP%` commonly contains `RUNNER~1`) while shell APIs return the
/// long form. `GetLongPathNameW` expands those aliases without following
/// symlinks or junctions, unlike full canonicalization; missing trailing
/// components are re-appended unchanged so broken shortcuts still resolve by
/// their lexical install-root ownership. Verbatim prefixes are namespace
/// syntax, not distinct filesystem identity.
fn hunter_filesystem_path_identity(path: &str) -> String {
    let lexical = normalized_hunter_namespace(path);
    let source = std::path::Path::new(path);
    if !source.is_absolute() {
        return lexical;
    }

    let mut missing_components = Vec::new();
    let mut cursor = source.to_path_buf();
    loop {
        if let Some(mut long) = long_path_name(&cursor) {
            for component in missing_components.iter().rev() {
                long.push(component);
            }
            return normalized_hunter_namespace(&long.to_string_lossy());
        }
        let Some(component) = cursor.file_name().map(|name| name.to_os_string()) else {
            return lexical;
        };
        missing_components.push(component);
        if !cursor.pop() {
            return lexical;
        }
    }
}

fn hunter_path_is_same_or_child(path: &str, root: &str) -> bool {
    !root.is_empty()
        && (path == root
            || path
                .strip_prefix(root)
                .is_some_and(|rest| rest.starts_with('\\')))
}

/// Match a filesystem path against inventory install locations with
/// conservative longest-location ordering. A location must either equal the
/// target or contain it across a path-separator boundary; string-prefix
/// sibling collisions never count. Matches sort deepest-first and are
/// deduplicated by stable id. This is the single matching rule shared by live
/// windows, shortcuts, dropped files, and tray owners.
pub fn inventory_entries_matching_path<'a>(
    entries: &'a [InstallEntry],
    target_path: &str,
) -> Vec<&'a InstallEntry> {
    let target_path = hunter_filesystem_path_identity(target_path);
    let mut matches = entries
        .iter()
        .filter_map(|entry| {
            let location = entry.install_location.as_deref()?;
            let root = hunter_filesystem_path_identity(location);
            hunter_path_is_same_or_child(&target_path, &root).then_some((entry, root.len()))
        })
        .collect::<Vec<_>>();
    matches.sort_by(|left, right| {
        right
            .1
            .cmp(&left.1)
            .then_with(|| left.0.stable_id.cmp(&right.0.stable_id))
    });
    matches.dedup_by(|left, right| left.0.stable_id == right.0.stable_id);
    matches
        .into_iter()
        .map(|(entry, _root_len)| entry)
        .collect()
}

fn hunter_matches_for_path(
    process_path: &str,
    entries: &[InstallEntry],
) -> Vec<HunterInstallMatch> {
    inventory_entries_matching_path(entries, process_path)
        .into_iter()
        .map(|entry| HunterInstallMatch {
            stable_id: entry.stable_id.clone(),
            display_name: entry.display_name.clone(),
            install_location: entry.install_location.clone().unwrap_or_default(),
        })
        .collect()
}

fn hunter_resolution_state(matches: &[HunterInstallMatch]) -> HunterResolutionState {
    match matches.len() {
        0 => HunterResolutionState::Unresolved,
        1 => HunterResolutionState::Matched,
        _ => HunterResolutionState::Ambiguous,
    }
}

/// Resolve a filesystem-backed hunter target to installed-product evidence.
/// `.lnk` input resolves through the shortcut target; every other input must
/// exist as written. Neither the file name nor any displayed shortcut label
/// participates in identity matching. The result is `matched` only for exactly
/// one inventory candidate, `ambiguous` when nested install locations produce
/// several candidates, and `unresolved` when none do.
pub fn resolve_hunter_path_target(
    source_path: &str,
    target_kind: HunterTargetKind,
    entries: &[InstallEntry],
) -> Result<HunterPathIdentity, String> {
    if !matches!(
        target_kind,
        HunterTargetKind::DesktopShortcut | HunterTargetKind::DroppedFile
    ) {
        return Err(
            "filesystem hunter resolution requires a shortcut or dropped-file target".into(),
        );
    }
    let source = std::path::Path::new(source_path);
    if !source.exists() {
        return Err("hunter filesystem target does not exist".into());
    }
    let shortcut = if source
        .extension()
        .and_then(|extension| extension.to_str())
        .is_some_and(|extension| extension.eq_ignore_ascii_case("lnk"))
    {
        Some(resolve_shortcut_link(source_path)?)
    } else {
        None
    };
    let target_path = shortcut
        .as_ref()
        .map(|resolved| resolved.target_path.clone())
        .unwrap_or_else(|| source_path.to_string());
    let display_label = source
        .file_name()
        .map(|name| name.to_string_lossy().into_owned())
        .filter(|name| !name.is_empty())
        .unwrap_or_else(|| source_path.to_string());
    let install_matches = hunter_matches_for_path(&target_path, entries);
    let resolution_state = hunter_resolution_state(&install_matches);
    Ok(HunterPathIdentity {
        target_kind,
        display_label,
        source_path: source_path.to_string(),
        target_path,
        shortcut,
        ambiguous: matches!(resolution_state, HunterResolutionState::Ambiguous),
        install_matches,
        resolution_state,
    })
}

#[cfg(windows)]
struct ComApartment;

#[cfg(windows)]
impl Drop for ComApartment {
    fn drop(&mut self) {
        // SAFETY: this guard is constructed only after a successful matching
        // CoInitializeEx on the current thread, and it is dropped at most once.
        unsafe {
            windows::Win32::System::Com::CoUninitialize();
        }
    }
}

#[cfg(windows)]
fn com_apartment() -> Result<ComApartment, String> {
    use windows::Win32::System::Com::{COINIT_APARTMENTTHREADED, CoInitializeEx};

    // SAFETY: COM initialization affects only the current thread. The guard
    // performs exactly one matching CoUninitialize when initialization succeeds.
    unsafe {
        CoInitializeEx(None, COINIT_APARTMENTTHREADED)
            .ok()
            .map_err(|error| format!("failed to initialize COM: {error}"))?;
    }
    Ok(ComApartment)
}

fn window_class_name(hwnd: windows_sys::Win32::Foundation::HWND) -> String {
    let mut buffer = [0u16; 256];
    // SAFETY: the buffer is live and writable for the synchronous call; the
    // copied length returned by Windows bounds the UTF-16 slice read below.
    let copied = unsafe {
        windows_sys::Win32::UI::WindowsAndMessaging::GetClassNameW(
            hwnd,
            buffer.as_mut_ptr(),
            buffer.len() as i32,
        )
    };
    if copied <= 0 {
        String::new()
    } else {
        String::from_utf16_lossy(&buffer[..copied as usize])
    }
}

fn parent_chain_classes(
    mut hwnd: windows_sys::Win32::Foundation::HWND,
    depth: usize,
) -> Vec<String> {
    let mut classes = Vec::new();
    for _ in 0..depth {
        if hwnd.is_null() {
            break;
        }
        classes.push(window_class_name(hwnd));
        // SAFETY: GetParent is a pure synchronous query.
        hwnd = unsafe { windows_sys::Win32::UI::WindowsAndMessaging::GetParent(hwnd) };
    }
    classes
}

fn is_desktop_listview(hwnd: windows_sys::Win32::Foundation::HWND) -> bool {
    let classes = parent_chain_classes(hwnd, 3);
    classes.len() >= 3
        && classes[0].eq_ignore_ascii_case("SysListView32")
        && classes[1].eq_ignore_ascii_case("SHELLDLL_DefView")
        && (classes[2].eq_ignore_ascii_case("Progman")
            || classes[2].eq_ignore_ascii_case("WorkerW"))
}

fn strip_lnk_extension(value: &str) -> Option<&str> {
    let bytes = value.as_bytes();
    let suffix_start = bytes.len().checked_sub(4)?;
    bytes[suffix_start..]
        .eq_ignore_ascii_case(b".lnk")
        .then(|| &value[..suffix_start])
}

#[cfg(windows)]
fn desktop_item_name_at_point(
    x: i32,
    y: i32,
    desktop_listview: windows_sys::Win32::Foundation::HWND,
    automation: &windows::Win32::UI::Accessibility::IUIAutomation,
) -> Result<Option<String>, String> {
    use windows::Win32::UI::Accessibility::UIA_ListItemControlTypeId;

    // SAFETY: all UI Automation calls are synchronous queries on COM objects
    // owned by this function. POINT is passed by value as the API requires.
    let element =
        unsafe { automation.ElementFromPoint(windows::Win32::Foundation::POINT { x, y }) }
            .map_err(|error| format!("desktop automation hit-test failed: {error}"))?;
    // SAFETY: synchronous query on the live element.
    let control_type = unsafe { element.CurrentControlType() }
        .map_err(|error| format!("desktop automation control type unavailable: {error}"))?;
    if control_type != UIA_ListItemControlTypeId {
        return Ok(None);
    }
    let mut host_process_id = 0u32;
    // SAFETY: host_process_id is a live stack out-parameter for the call.
    unsafe {
        windows_sys::Win32::UI::WindowsAndMessaging::GetWindowThreadProcessId(
            desktop_listview,
            &mut host_process_id,
        );
    }
    // SAFETY: synchronous query on the live element.
    let element_process_id = unsafe { element.CurrentProcessId() }
        .map_err(|error| format!("desktop automation process unavailable: {error}"))?;
    if host_process_id == 0 || element_process_id as u32 != host_process_id {
        return Err(
            "desktop automation hit-test crossed a process boundary; refusing shortcut correlation"
                .into(),
        );
    }
    // SAFETY: synchronous query on the live element; the returned BSTR is
    // owned and released by the windows crate wrapper.
    let name = unsafe { element.CurrentName() }
        .map_err(|error| format!("desktop item label unavailable: {error}"))?
        .to_string();
    let name = name.trim();
    if name.is_empty() {
        return Err("desktop item label was empty; refusing shortcut correlation".into());
    }
    Ok(Some(name.to_string()))
}

#[cfg(windows)]
fn desktop_shell_item_path_for_label(display_name: &str) -> Result<String, String> {
    use windows::Win32::System::Com::{CLSCTX_INPROC_SERVER, CoCreateInstance};
    use windows::Win32::System::Variant::VARIANT;
    use windows::Win32::UI::Shell::{IShellDispatch, Shell};

    const SSF_DESKTOP: i32 = 0;
    const DESKTOP_ITEM_LIMIT: i32 = 1024;

    struct NamedShellItem {
        name: String,
        path: String,
        is_link: bool,
    }

    // SAFETY: the Shell object and all interfaces derived from it are used
    // synchronously on this apartment thread and released by their owned COM
    // wrappers before the apartment guard drops.
    let items = unsafe {
        let shell: IShellDispatch = CoCreateInstance(&Shell, None, CLSCTX_INPROC_SERVER)
            .map_err(|error| format!("Shell.Application creation failed: {error}"))?;
        let folder = shell
            .NameSpace(&VARIANT::from(SSF_DESKTOP))
            .map_err(|error| format!("desktop shell folder unavailable: {error}"))?;
        let items = folder
            .Items()
            .map_err(|error| format!("desktop shell items unavailable: {error}"))?;
        let count = items
            .Count()
            .map_err(|error| format!("desktop shell item count unavailable: {error}"))?;
        if !(0..=DESKTOP_ITEM_LIMIT).contains(&count) {
            return Err(format!(
                "desktop shell item count {count} exceeds the safe correlation limit"
            ));
        }
        let mut result = Vec::new();
        for index in 0..count {
            let item = items
                .Item(&VARIANT::from(index))
                .map_err(|error| format!("desktop shell item {index} unavailable: {error}"))?;
            let name = item
                .Name()
                .map_err(|error| format!("desktop shell item {index} name unavailable: {error}"))?
                .to_string();
            let path = item
                .Path()
                .map_err(|error| format!("desktop shell item {index} path unavailable: {error}"))?
                .to_string();
            let is_link = bool::from(item.IsLink().map_err(|error| {
                format!("desktop shell item {index} kind unavailable: {error}")
            })?);
            result.push(NamedShellItem {
                name,
                path,
                is_link,
            });
        }
        result
    };

    let exact = items
        .iter()
        .filter(|item| item.name.eq_ignore_ascii_case(display_name))
        .collect::<Vec<_>>();
    let selected = match exact.len() {
        1 => exact[0],
        0 => {
            // Some shell versions expose the hidden .lnk suffix in the shell
            // object name even though the visible desktop label omits it. Use
            // that fallback only when no exact item exists; multiple fallback
            // links are ambiguity, not a guess.
            let fallback = items
                .iter()
                .filter(|item| {
                    item.is_link
                        && item.path.to_lowercase().ends_with(".lnk")
                        && strip_lnk_extension(&item.name)
                            .is_some_and(|stem| stem.eq_ignore_ascii_case(display_name))
                })
                .collect::<Vec<_>>();
            match fallback.len() {
                1 => fallback[0],
                0 => {
                    return Err(
                        "desktop item label could not be correlated with a filesystem entry".into(),
                    );
                }
                _ => {
                    return Err(
                        "desktop label maps to multiple shortcuts across merged desktop folders"
                            .into(),
                    );
                }
            }
        }
        _ => {
            return Err(
                "desktop label maps to multiple items across merged desktop folders".into(),
            );
        }
    };
    if !selected.is_link || !selected.path.to_lowercase().ends_with(".lnk") {
        return Err("desktop item is not a filesystem shortcut".into());
    }
    Ok(selected.path.clone())
}

/// Resolve the desktop shortcut at a physical screen point. `Ok(None)` means
/// the point is not a desktop item; `Err` means it is one but correlation or
/// identity resolution could not be made safe. Correlation uses UI Automation
/// only to identify the visible item and Shell folder enumeration only to
/// find its filesystem path. The label never participates in product identity.
#[cfg(windows)]
pub fn resolve_desktop_shortcut_at_point(
    x: i32,
    y: i32,
    entries: &[InstallEntry],
) -> Result<Option<HunterPathIdentity>, String> {
    use windows::Win32::System::Com::{CLSCTX_INPROC_SERVER, CoCreateInstance};
    use windows::Win32::UI::Accessibility::{CUIAutomation, IUIAutomation};
    use windows_sys::Win32::Foundation::POINT;
    use windows_sys::Win32::UI::WindowsAndMessaging::WindowFromPoint;

    // SAFETY: WindowFromPoint is a pure query; the returned HWND is used only
    // for further synchronous queries.
    let hwnd = unsafe { WindowFromPoint(POINT { x, y }) };
    if hwnd.is_null() || !is_desktop_listview(hwnd) {
        return Ok(None);
    }
    let _com = com_apartment()?;
    // SAFETY: the UI Automation object is an owned in-process COM object used
    // only on this apartment thread.
    let automation: IUIAutomation = unsafe {
        CoCreateInstance(&CUIAutomation, None, CLSCTX_INPROC_SERVER)
            .map_err(|error| format!("UI Automation creation failed: {error}"))?
    };
    let Some(display_name) = desktop_item_name_at_point(x, y, hwnd, &automation)? else {
        return Ok(None);
    };
    let path = desktop_shell_item_path_for_label(&display_name)?;
    resolve_hunter_path_target(&path, HunterTargetKind::DesktopShortcut, entries).map(Some)
}

#[cfg(not(windows))]
pub fn resolve_desktop_shortcut_at_point(
    _x: i32,
    _y: i32,
    _entries: &[InstallEntry],
) -> Result<Option<HunterPathIdentity>, String> {
    Ok(None)
}

struct WindowClassEnumeration {
    class_name: String,
    windows: Vec<windows_sys::Win32::Foundation::HWND>,
}

unsafe extern "system" fn enum_windows_by_class(
    hwnd: windows_sys::Win32::Foundation::HWND,
    state: windows_sys::Win32::Foundation::LPARAM,
) -> i32 {
    // SAFETY: `state` is the live WindowClassEnumeration supplied by the
    // synchronous EnumWindows/EnumChildWindows caller below. The callback
    // copies only hwnd values and never retains the state pointer.
    unsafe {
        let enumeration = state as *mut WindowClassEnumeration;
        if enumeration.is_null() {
            return 0;
        }
        if window_class_name(hwnd).eq_ignore_ascii_case(&(*enumeration).class_name) {
            (*enumeration).windows.push(hwnd);
        }
        1
    }
}

fn enumerate_windows_by_class(
    parent: Option<windows_sys::Win32::Foundation::HWND>,
    class_name: &str,
) -> Vec<windows_sys::Win32::Foundation::HWND> {
    let mut enumeration = WindowClassEnumeration {
        class_name: class_name.into(),
        windows: Vec::new(),
    };
    // SAFETY: `enumeration` is live for the entire synchronous enumeration;
    // the callback does not retain its address after the call returns.
    unsafe {
        if let Some(parent) = parent {
            windows_sys::Win32::UI::WindowsAndMessaging::EnumChildWindows(
                parent,
                Some(enum_windows_by_class),
                (&mut enumeration as *mut WindowClassEnumeration)
                    as windows_sys::Win32::Foundation::LPARAM,
            );
        } else {
            windows_sys::Win32::UI::WindowsAndMessaging::EnumWindows(
                Some(enum_windows_by_class),
                (&mut enumeration as *mut WindowClassEnumeration)
                    as windows_sys::Win32::Foundation::LPARAM,
            );
        }
    }
    enumeration.windows
}

fn push_unique_window(
    windows: &mut Vec<windows_sys::Win32::Foundation::HWND>,
    hwnd: windows_sys::Win32::Foundation::HWND,
) {
    if !hwnd.is_null() && !windows.contains(&hwnd) {
        windows.push(hwnd);
    }
}

fn window_rect(
    hwnd: windows_sys::Win32::Foundation::HWND,
) -> Option<windows_sys::Win32::Foundation::RECT> {
    let mut rect = windows_sys::Win32::Foundation::RECT {
        left: 0,
        top: 0,
        right: 0,
        bottom: 0,
    };
    // SAFETY: rect is a live stack out-parameter for the synchronous call.
    let ok = unsafe { windows_sys::Win32::UI::WindowsAndMessaging::GetWindowRect(hwnd, &mut rect) };
    (ok != 0).then_some(rect)
}

fn rect_contains_point(rect: &windows_sys::Win32::Foundation::RECT, x: i32, y: i32) -> bool {
    x >= rect.left && x < rect.right && y >= rect.top && y < rect.bottom
}

fn notification_area_contains_point(
    x: i32,
    y: i32,
    point_hwnd: windows_sys::Win32::Foundation::HWND,
) -> bool {
    // Tray geometry is queried across every taskbar top-level window rather
    // than FindWindow's first match: secondary monitors can each host a
    // Shell_SecondaryTrayWnd at disjoint physical virtual-screen coordinates.
    for taskbar_class in ["Shell_TrayWnd", "Shell_SecondaryTrayWnd"] {
        for taskbar in enumerate_windows_by_class(None, taskbar_class) {
            for notify in enumerate_windows_by_class(Some(taskbar), "TrayNotifyWnd") {
                if window_rect(notify).is_some_and(|rect| rect_contains_point(&rect, x, y)) {
                    return true;
                }
            }
        }
    }
    if point_hwnd.is_null() {
        return false;
    }
    // SAFETY: GetAncestor is a pure synchronous query.
    let root = unsafe {
        windows_sys::Win32::UI::WindowsAndMessaging::GetAncestor(
            point_hwnd,
            windows_sys::Win32::UI::WindowsAndMessaging::GA_ROOT,
        )
    };
    let root_class = window_class_name(root);
    root_class.eq_ignore_ascii_case("NotifyIconOverflowWindow")
        || root_class.eq_ignore_ascii_case("TopLevelWindowForOverflowXamlIsland")
}

fn legacy_tray_toolbars() -> Vec<windows_sys::Win32::Foundation::HWND> {
    let mut result = Vec::new();
    // Enumeration deliberately covers every taskbar instance, not only the
    // primary one. The toolbar remains a legacy shell implementation detail;
    // callers fail closed whenever this shape is absent.
    for taskbar_class in ["Shell_TrayWnd", "Shell_SecondaryTrayWnd"] {
        for taskbar in enumerate_windows_by_class(None, taskbar_class) {
            for notify in enumerate_windows_by_class(Some(taskbar), "TrayNotifyWnd") {
                for pager in enumerate_windows_by_class(Some(notify), "SysPager") {
                    for toolbar in enumerate_windows_by_class(Some(pager), "ToolbarWindow32") {
                        push_unique_window(&mut result, toolbar);
                    }
                }
            }
        }
    }
    for overflow_class in [
        "NotifyIconOverflowWindow",
        "TopLevelWindowForOverflowXamlIsland",
    ] {
        for overflow in enumerate_windows_by_class(None, overflow_class) {
            for toolbar in enumerate_windows_by_class(Some(overflow), "ToolbarWindow32") {
                push_unique_window(&mut result, toolbar);
            }
        }
    }
    result
}

fn process_pointer_width_matches(
    process: windows_sys::Win32::Foundation::HANDLE,
) -> Result<bool, String> {
    let mut remote_wow64 = 0;
    // SAFETY: process is a live handle opened by the caller, and remote_wow64
    // is a live stack out-parameter. IsWow64Process is a pure query.
    let remote_ok = unsafe {
        windows_sys::Win32::System::Threading::IsWow64Process(process, &mut remote_wow64)
    };
    if remote_ok == 0 {
        return Err("could not determine tray host process architecture".into());
    }
    let mut current_wow64 = 0;
    // SAFETY: GetCurrentProcess returns a pseudo-handle valid for this exact
    // synchronous query; it is not closed. current_wow64 is a live stack
    // out-parameter.
    let current_ok = unsafe {
        windows_sys::Win32::System::Threading::IsWow64Process(
            windows_sys::Win32::System::Threading::GetCurrentProcess(),
            &mut current_wow64,
        )
    };
    if current_ok == 0 {
        return Err("could not determine picker process architecture".into());
    }
    // IsWow64Process(process)=false means either a native process on a 32-bit
    // host or a native 64-bit process on a 64-bit host. The current process
    // disambiguates the host: a 64-bit current process cannot exist on a
    // 32-bit host, and a 32-bit current process under WOW64 proves a 64-bit
    // host. Refuse mismatched widths rather than interpreting a TBBUTTON or
    // tray-owner pointer with the wrong layout.
    let host_is_64_bit = std::mem::size_of::<usize>() == 8 || current_wow64 != 0;
    let remote_pointer_width = if remote_wow64 != 0 {
        4
    } else if host_is_64_bit {
        8
    } else {
        4
    };
    Ok(remote_pointer_width == std::mem::size_of::<usize>())
}

fn read_remote_value<T: Copy>(
    process: windows_sys::Win32::Foundation::HANDLE,
    address: usize,
) -> Result<T, String> {
    let mut value = std::mem::MaybeUninit::<T>::uninit();
    let mut bytes_read = 0usize;
    // SAFETY: process is a live handle opened with PROCESS_VM_READ. The
    // destination is a live, correctly sized MaybeUninit buffer, and the value
    // is initialized only after Windows reports a complete exact-size read.
    let ok = unsafe {
        windows_sys::Win32::System::Diagnostics::Debug::ReadProcessMemory(
            process,
            address as *const core::ffi::c_void,
            value.as_mut_ptr().cast(),
            std::mem::size_of::<T>(),
            &mut bytes_read,
        )
    };
    if ok == 0 || bytes_read != std::mem::size_of::<T>() {
        return Err("legacy tray ownership data could not be read".into());
    }
    // SAFETY: the exact-size read check above proves the whole value was
    // initialized by ReadProcessMemory.
    Ok(unsafe { value.assume_init() })
}

fn tray_identity_from_owner(
    owner_hwnd: windows_sys::Win32::Foundation::HWND,
    entries: &[InstallEntry],
) -> Option<HunterWindowIdentity> {
    if owner_hwnd.is_null() {
        return None;
    }
    // SAFETY: IsWindow is a pure synchronous query.
    if unsafe { windows_sys::Win32::UI::WindowsAndMessaging::IsWindow(owner_hwnd) } == 0 {
        return None;
    }
    let mut process_id = 0u32;
    // SAFETY: process_id is a live stack out-parameter for the synchronous call.
    unsafe {
        windows_sys::Win32::UI::WindowsAndMessaging::GetWindowThreadProcessId(
            owner_hwnd,
            &mut process_id,
        );
    }
    if process_id == 0 {
        return None;
    }
    let identity = process_identity(process_id);
    let process_path = identity.as_ref().map(|value| value.executable_path.clone());
    let creation_filetime = identity.map(|value| value.creation_filetime);
    let install_matches = process_path
        .as_deref()
        .map(|path| hunter_matches_for_path(path, entries))
        .unwrap_or_default();
    // Do not send WM_GETTEXT to the owner merely to decorate the row: a hung
    // tray-owner process would otherwise wedge the resolver worker behind a
    // synchronous cross-process message. The executable name is honest
    // display evidence when available; identity still comes only from the
    // exact process path below.
    let title = process_path
        .as_deref()
        .and_then(|path| {
            std::path::Path::new(path)
                .file_name()
                .map(|name| name.to_string_lossy().into_owned())
        })
        .filter(|name| !name.is_empty())
        .unwrap_or_else(|| format!("tray icon owner pid {process_id}"));
    Some(HunterWindowIdentity {
        hwnd: owner_hwnd as isize,
        title,
        target_kind: HunterTargetKind::TrayIcon,
        process_id,
        process_path,
        creation_filetime,
        ambiguous: install_matches.len() > 1,
        install_matches,
    })
}

fn send_tray_message_timeout(
    toolbar: windows_sys::Win32::Foundation::HWND,
    message: u32,
    wparam: usize,
    lparam: isize,
) -> Result<isize, String> {
    use windows_sys::Win32::UI::WindowsAndMessaging::{SMTO_ABORTIFHUNG, SendMessageTimeoutW};

    let mut message_result = 0usize;
    // SAFETY: message_result is a live stack out-parameter. The timeout form
    // is deliberate: the tray toolbar is owned by Explorer, and a hung shell
    // must never wedge resolver worker threads behind a synchronous
    // SendMessageW that cannot return.
    let completed = unsafe {
        SendMessageTimeoutW(
            toolbar,
            message,
            wparam,
            lparam,
            SMTO_ABORTIFHUNG,
            750,
            &mut message_result,
        )
    };
    if completed == 0 {
        return Err("legacy tray toolbar did not answer within the safety timeout".into());
    }
    Ok(message_result as isize)
}

fn legacy_tray_hit_in_toolbar(
    toolbar: windows_sys::Win32::Foundation::HWND,
    x: i32,
    y: i32,
    entries: &[InstallEntry],
) -> Result<Option<HunterWindowIdentity>, String> {
    use windows_sys::Win32::System::Memory::{
        MEM_COMMIT, MEM_RELEASE, MEM_RESERVE, PAGE_READWRITE, VirtualAllocEx, VirtualFreeEx,
    };
    use windows_sys::Win32::System::Threading::{
        OpenProcess, PROCESS_QUERY_LIMITED_INFORMATION, PROCESS_VM_OPERATION, PROCESS_VM_READ,
    };
    use windows_sys::Win32::UI::Controls::{TB_BUTTONCOUNT, TB_GETBUTTON, TB_GETRECT, TBBUTTON};

    let mut host_process_id = 0u32;
    // SAFETY: host_process_id is a live stack out-parameter for the call.
    unsafe {
        windows_sys::Win32::UI::WindowsAndMessaging::GetWindowThreadProcessId(
            toolbar,
            &mut host_process_id,
        );
    }
    if host_process_id == 0 {
        return Err("legacy tray toolbar process is unavailable".into());
    }
    // SAFETY: OpenProcess returns an owned kernel handle or null. The handle
    // is closed exactly once after the scoped reads below, including errors.
    let process = unsafe {
        OpenProcess(
            PROCESS_VM_OPERATION | PROCESS_VM_READ | PROCESS_QUERY_LIMITED_INFORMATION,
            0,
            host_process_id,
        )
    };
    if process.is_null() {
        return Err("legacy tray toolbar process cannot be queried".into());
    }
    let result = (|| {
        if !process_pointer_width_matches(process)? {
            return Err(
                "picker and tray host architectures differ; refusing legacy tray interpretation"
                    .into(),
            );
        }
        // SAFETY: VirtualAllocEx reserves one small read/write block in the
        // tray host solely as the documented cross-process output buffer for
        // toolbar messages. The block is freed exactly once below. No code or
        // persistent data is written by WCleaner; the toolbar control writes
        // the response structure before WCleaner reads it back.
        let remote = unsafe {
            VirtualAllocEx(
                process,
                std::ptr::null(),
                128,
                MEM_COMMIT | MEM_RESERVE,
                PAGE_READWRITE,
            )
        };
        if remote.is_null() {
            return Err("legacy tray response allocation failed".into());
        }
        let remote_result = (|| {
            // The toolbar handle is queried only through bounded timeout
            // messages. A nonpositive or implausibly large count is treated
            // as an unsupported shell layout rather than trusted.
            let count = send_tray_message_timeout(toolbar, TB_BUTTONCOUNT, 0, 0)?;
            if !(0..=512).contains(&count) {
                return Err("legacy tray toolbar reported an invalid button count".into());
            }
            for index in 0..count {
                // `remote` points inside the tray host process, as
                // TB_GETBUTTON requires for cross-process toolbar output, and
                // remains allocated until after every read in this loop.
                let got = send_tray_message_timeout(
                    toolbar,
                    TB_GETBUTTON,
                    index as usize,
                    remote as isize,
                )?;
                if got == 0 {
                    continue;
                }
                let button: TBBUTTON = read_remote_value(process, remote as usize)?;
                if button.dwData == 0
                    || !button.dwData.is_multiple_of(std::mem::align_of::<usize>())
                {
                    continue;
                }
                // Same cross-process output contract as TB_GETBUTTON;
                // TB_GETRECT writes a RECT into the allocated remote block.
                let got_rect = send_tray_message_timeout(
                    toolbar,
                    TB_GETRECT,
                    button.idCommand as usize,
                    remote as isize,
                )?;
                if got_rect == 0 {
                    continue;
                }
                let mut rect: windows_sys::Win32::Foundation::RECT =
                    read_remote_value(process, remote as usize)?;
                // SAFETY: rect is two contiguous POINT values in memory, the
                // documented MapWindowPoints rectangle form. hwndto=0 converts
                // toolbar client coordinates to physical screen coordinates.
                unsafe {
                    windows_sys::Win32::Graphics::Gdi::MapWindowPoints(
                        toolbar,
                        std::ptr::null_mut(),
                        (&mut rect as *mut windows_sys::Win32::Foundation::RECT)
                            .cast::<windows_sys::Win32::Foundation::POINT>(),
                        2,
                    );
                }
                if !rect_contains_point(&rect, x, y) {
                    continue;
                }
                // The legacy notification toolbar stores a pointer to private
                // tray data in dwData; its first pointer-sized field is the
                // owner HWND. This layout is undocumented, so every derived
                // value is validated as a live window with a live owning
                // process before identity is offered. Any shape, architecture,
                // or read failure is an unresolved target rather than a guess.
                let owner_value: usize = read_remote_value(process, button.dwData)?;
                let owner_hwnd = owner_value as windows_sys::Win32::Foundation::HWND;
                return tray_identity_from_owner(owner_hwnd, entries)
                    .map(Some)
                    .ok_or_else(|| {
                        "legacy tray ownership data did not identify a live owner window".into()
                    });
            }
            Ok(None)
        })();
        // SAFETY: `remote` is the live allocation returned above; size zero
        // with MEM_RELEASE releases the whole allocation exactly once.
        unsafe {
            VirtualFreeEx(process, remote, 0, MEM_RELEASE);
        }
        remote_result
    })();
    // SAFETY: process is the owned handle opened above and is closed exactly
    // once after all reads and the remote allocation are complete.
    unsafe {
        windows_sys::Win32::Foundation::CloseHandle(process);
    }
    result
}

const PICKER_TRAY_ICON_ID: u32 = 0x5743;
const WM_PICKER_TRAY_CALLBACK: u32 = windows_sys::Win32::UI::WindowsAndMessaging::WM_USER + 0x357;

struct PickerTrayThreadToken {
    hwnd: isize,
    thread_id: u32,
}

thread_local! {
    /// Set by the tray owner window's WM_DESTROY on its owning thread. The
    /// worker uses it to preserve exactly-one destruction even if an outside
    /// close path ever reaches the message-only window.
    static PICKER_TRAY_WINDOW_DESTROYED: std::cell::Cell<bool> =
        const { std::cell::Cell::new(false) };
}

fn destroy_picker_tray_window(hwnd: windows_sys::Win32::Foundation::HWND) {
    if hwnd.is_null() || PICKER_TRAY_WINDOW_DESTROYED.with(std::cell::Cell::get) {
        return;
    }
    // SAFETY: the caller is the tray worker thread that owns this window.
    // DestroyWindow synchronously raises WM_DESTROY on that same thread, whose
    // handler records destruction before any later cleanup path can repeat it.
    unsafe {
        windows_sys::Win32::UI::WindowsAndMessaging::DestroyWindow(hwnd);
    }
}

struct PickerWindowSearch {
    process_id: u32,
    hwnd: windows_sys::Win32::Foundation::HWND,
}

unsafe extern "system" fn enum_current_process_picker_window(
    hwnd: windows_sys::Win32::Foundation::HWND,
    state: windows_sys::Win32::Foundation::LPARAM,
) -> i32 {
    // SAFETY: `state` is the live `PickerWindowSearch` supplied by the
    // synchronous EnumWindows caller in restore_picker_window; the callback
    // never retains it. Only metadata queries are used — deliberately no
    // GetWindowText/WM_GETTEXT, which can synchronously wait on the picker UI
    // thread while that same thread may be joining this tray thread during
    // shutdown. The standalone picker process has exactly one visible
    // top-level window, so process ownership plus visibility is the safe
    // restoration identity here; it is never hunter target identity.
    unsafe {
        let search = state as *mut PickerWindowSearch;
        if search.is_null() {
            return 0;
        }
        let mut process_id = 0u32;
        windows_sys::Win32::UI::WindowsAndMessaging::GetWindowThreadProcessId(
            hwnd,
            &mut process_id,
        );
        if process_id != (*search).process_id {
            return 1;
        }
        if windows_sys::Win32::UI::WindowsAndMessaging::IsWindowVisible(hwnd) != 0
            || windows_sys::Win32::UI::WindowsAndMessaging::IsIconic(hwnd) != 0
        {
            (*search).hwnd = hwnd;
            return 0;
        }
        1
    }
}

fn restore_picker_window() {
    let mut search = PickerWindowSearch {
        process_id: std::process::id(),
        hwnd: std::ptr::null_mut(),
    };
    // SAFETY: `search` is live for the whole synchronous enumeration and the
    // callback does not retain its address.
    unsafe {
        windows_sys::Win32::UI::WindowsAndMessaging::EnumWindows(
            Some(enum_current_process_picker_window),
            (&mut search as *mut PickerWindowSearch) as windows_sys::Win32::Foundation::LPARAM,
        );
    }
    if search.hwnd.is_null() {
        return;
    }
    // SAFETY: the hwnd belongs to this process and was revalidated by the
    // enumeration immediately before these best-effort window-placement
    // requests. The restoring calls run on the tray worker while the picker
    // window belongs to the UI thread, so the asynchronous placement forms
    // are deliberate: the UI thread may already be joining this worker during
    // shutdown, and a synchronous cross-thread placement could deadlock it.
    // Failure only means the shell refused foregrounding; no target state is
    // inferred from the return values.
    unsafe {
        windows_sys::Win32::UI::WindowsAndMessaging::ShowWindowAsync(
            search.hwnd,
            windows_sys::Win32::UI::WindowsAndMessaging::SW_RESTORE,
        );
        windows_sys::Win32::UI::WindowsAndMessaging::SetWindowPos(
            search.hwnd,
            windows_sys::Win32::UI::WindowsAndMessaging::HWND_TOP,
            0,
            0,
            0,
            0,
            windows_sys::Win32::UI::WindowsAndMessaging::SWP_NOMOVE
                | windows_sys::Win32::UI::WindowsAndMessaging::SWP_NOSIZE
                | windows_sys::Win32::UI::WindowsAndMessaging::SWP_ASYNCWINDOWPOS,
        );
        windows_sys::Win32::UI::WindowsAndMessaging::SetForegroundWindow(search.hwnd);
    }
}

unsafe extern "system" fn picker_tray_window_proc(
    hwnd: windows_sys::Win32::Foundation::HWND,
    message: u32,
    wparam: windows_sys::Win32::Foundation::WPARAM,
    lparam: windows_sys::Win32::Foundation::LPARAM,
) -> windows_sys::Win32::Foundation::LRESULT {
    // SAFETY: this procedure only handles messages for the tray owner window
    // created on its owning thread. It stores no raw state and every fallback
    // is delegated to DefWindowProcW for the same live hwnd.
    unsafe {
        if message == WM_PICKER_TRAY_CALLBACK {
            // Unversioned tray callbacks carry the mouse message in lParam.
            // Masking the low word also accepts the versioned callback shape;
            // either way clicks only ever restore the picker, never select a
            // hunter target.
            let mouse_message = (lparam as u32) & 0xffff;
            if matches!(
                mouse_message,
                windows_sys::Win32::UI::WindowsAndMessaging::WM_LBUTTONUP
                    | windows_sys::Win32::UI::WindowsAndMessaging::WM_LBUTTONDBLCLK
                    | windows_sys::Win32::UI::WindowsAndMessaging::WM_RBUTTONUP
            ) {
                restore_picker_window();
            }
            return 0;
        }
        if message == windows_sys::Win32::UI::WindowsAndMessaging::WM_CLOSE {
            windows_sys::Win32::UI::WindowsAndMessaging::DestroyWindow(hwnd);
            return 0;
        }
        if message == windows_sys::Win32::UI::WindowsAndMessaging::WM_DESTROY {
            PICKER_TRAY_WINDOW_DESTROYED.with(|destroyed| destroyed.set(true));
            windows_sys::Win32::UI::WindowsAndMessaging::PostQuitMessage(0);
            return 0;
        }
        windows_sys::Win32::UI::WindowsAndMessaging::DefWindowProcW(hwnd, message, wparam, lparam)
    }
}

fn picker_tray_tooltip() -> [u16; 128] {
    let mut tip = [0u16; 128];
    let text = "WCleaner Picker — click to return";
    for (destination, source) in tip.iter_mut().zip(text.encode_utf16().take(127)) {
        *destination = source;
    }
    tip
}

fn picker_tray_thread(started: std::sync::mpsc::Sender<Result<PickerTrayThreadToken, String>>) {
    use windows_sys::Win32::System::LibraryLoader::GetModuleHandleW;
    use windows_sys::Win32::UI::Shell::{
        NIF_ICON, NIF_MESSAGE, NIF_TIP, NIM_ADD, NIM_DELETE, NOTIFYICONDATAW, Shell_NotifyIconW,
    };
    use windows_sys::Win32::UI::WindowsAndMessaging::{
        CreateWindowExW, DispatchMessageW, GetMessageW, HWND_MESSAGE, LoadIconW, MSG,
        RegisterClassW, TranslateMessage, WNDCLASSW,
    };

    let class_name = wide_null("WCleanerPickerTrayReturn");
    let window_name = wide_null("WCleaner Picker Tray Return");
    let mut icon = NOTIFYICONDATAW::default();
    let mut hwnd = std::ptr::null_mut();
    let created = (|| -> Result<PickerTrayThreadToken, String> {
        // SAFETY: all windowing objects in this block are created and owned on
        // this thread. The class name and window name vectors outlive their
        // synchronous registration/create calls; the tray icon is the shared
        // process resource and is never destroyed by WCleaner.
        unsafe {
            let instance = GetModuleHandleW(std::ptr::null());
            if instance.is_null() {
                return Err("current module handle unavailable for tray window".into());
            }
            let class = WNDCLASSW {
                lpfnWndProc: Some(picker_tray_window_proc),
                hInstance: instance,
                lpszClassName: class_name.as_ptr(),
                ..Default::default()
            };
            if RegisterClassW(&class) == 0
                && windows_sys::Win32::Foundation::GetLastError()
                    != windows_sys::Win32::Foundation::ERROR_CLASS_ALREADY_EXISTS
            {
                return Err(format!(
                    "tray window class registration failed: {}",
                    std::io::Error::last_os_error()
                ));
            }
            hwnd = CreateWindowExW(
                0,
                class_name.as_ptr(),
                window_name.as_ptr(),
                0,
                0,
                0,
                0,
                0,
                HWND_MESSAGE,
                std::ptr::null_mut(),
                instance,
                std::ptr::null(),
            );
            if hwnd.is_null() {
                return Err(format!(
                    "tray owner window creation failed: {}",
                    std::io::Error::last_os_error()
                ));
            }
            let tray_icon = LoadIconW(instance, icons::SWEEP);
            if tray_icon.is_null() {
                return Err("bundled WCleaner tray icon unavailable".into());
            }
            icon.cbSize = std::mem::size_of::<NOTIFYICONDATAW>() as u32;
            icon.hWnd = hwnd;
            icon.uID = PICKER_TRAY_ICON_ID;
            icon.uFlags = NIF_MESSAGE | NIF_ICON | NIF_TIP;
            icon.uCallbackMessage = WM_PICKER_TRAY_CALLBACK;
            icon.hIcon = tray_icon;
            icon.szTip = picker_tray_tooltip();
            if Shell_NotifyIconW(NIM_ADD, &icon) == 0 {
                return Err("notification-area icon registration failed".into());
            }
            Ok(PickerTrayThreadToken {
                hwnd: hwnd as isize,
                thread_id: windows_sys::Win32::System::Threading::GetCurrentThreadId(),
            })
        }
    })();

    let token = match created {
        Ok(token) => token,
        Err(error) => {
            // SAFETY: deleting an icon that was never added is a harmless
            // no-op and uses the same bounded icon data. Window destruction is
            // delegated to the single-owner helper.
            unsafe {
                Shell_NotifyIconW(NIM_DELETE, &icon);
            }
            destroy_picker_tray_window(hwnd);
            let _ = started.send(Err(error));
            return;
        }
    };
    if started.send(Ok(token)).is_err() {
        // The picker went away before startup completed. Do not leave an
        // orphaned icon behind merely because the startup channel closed.
        // SAFETY: same single-owner cleanup invariant as above.
        unsafe {
            Shell_NotifyIconW(NIM_DELETE, &icon);
        }
        destroy_picker_tray_window(hwnd);
        return;
    }

    // SAFETY: msg is a live stack structure reused only within this thread's
    // synchronous message loop. GetMessage errors (-1) and WM_QUIT (0) both
    // leave the loop so the tray icon is removed exactly once below.
    unsafe {
        let mut msg = MSG::default();
        loop {
            let result = GetMessageW(&mut msg, std::ptr::null_mut(), 0, 0);
            if result == 0 || result == -1 {
                break;
            }
            TranslateMessage(&msg);
            DispatchMessageW(&msg);
        }
        Shell_NotifyIconW(NIM_DELETE, &icon);
    }
    destroy_picker_tray_window(hwnd);
}

/// The picker's notification-area return path. zgx intentionally has no tray
/// API, so this narrow Windows adapter owns one message-only window, one tray
/// icon and one dedicated UI thread. A click on the icon restores this
/// process's picker window; it never participates in target resolution and
/// exposes no shell command or arbitrary action surface.
pub struct PickerTrayReturn {
    owner_hwnd: isize,
    thread_id: u32,
    thread: Option<std::thread::JoinHandle<()>>,
}

impl PickerTrayReturn {
    pub fn start() -> Result<Self, String> {
        let (started, wait) = std::sync::mpsc::channel();
        let thread = std::thread::spawn(move || picker_tray_thread(started));
        let token = wait
            .recv()
            .map_err(|_| "tray worker exited before reporting startup".to_string())??;
        Ok(Self {
            owner_hwnd: token.hwnd,
            thread_id: token.thread_id,
            thread: Some(thread),
        })
    }

    /// Owner window identity as an integer for validation harnesses only. It
    /// is not a stable public handle and must never be used as target identity.
    pub fn owner_hwnd_for_validation(&self) -> isize {
        self.owner_hwnd
    }

    /// The fixed icon id paired with the validation owner hwnd.
    pub fn icon_id_for_validation(&self) -> u32 {
        PICKER_TRAY_ICON_ID
    }
}

impl Drop for PickerTrayReturn {
    fn drop(&mut self) {
        // SAFETY: this is a non-mutating quit request to the exact worker
        // thread created by this guard. The worker alone destroys its window
        // after leaving the loop, preserving single-owner cleanup; no handle
        // is closed or destroyed here.
        unsafe {
            windows_sys::Win32::UI::WindowsAndMessaging::PostThreadMessageW(
                self.thread_id,
                windows_sys::Win32::UI::WindowsAndMessaging::WM_QUIT,
                0,
                0,
            );
        }
        if let Some(thread) = self.thread.take() {
            let _ = thread.join();
        }
    }
}

enum TrayPointLookup {
    NotTray,
    NoIcon,
    Unsupported(String),
    Resolved(HunterWindowIdentity),
}

fn resolve_tray_icon_at_point(
    x: i32,
    y: i32,
    point_hwnd: windows_sys::Win32::Foundation::HWND,
    entries: &[InstallEntry],
) -> TrayPointLookup {
    if !notification_area_contains_point(x, y, point_hwnd) {
        return TrayPointLookup::NotTray;
    }
    let toolbars = legacy_tray_toolbars();
    if toolbars.is_empty() {
        return TrayPointLookup::Unsupported(
            "notification-area icon ownership is unavailable for this shell layout; no target selected"
                .into(),
        );
    }
    let mut errors = Vec::new();
    for toolbar in toolbars {
        match legacy_tray_hit_in_toolbar(toolbar, x, y, entries) {
            Ok(Some(identity)) => return TrayPointLookup::Resolved(identity),
            Ok(None) => {}
            Err(error) => errors.push(error),
        }
    }
    if errors.is_empty() {
        TrayPointLookup::NoIcon
    } else {
        TrayPointLookup::Unsupported(format!(
            "tray icon ownership could not be established safely: {}",
            errors.join("; ")
        ))
    }
}

/// Resolve any hunter-supported surface at a physical virtual-screen point.
/// Coordinates are the same physical coordinates returned by GetCursorPos in
/// a per-monitor-DPI-aware process, so negative coordinates and differently
/// scaled secondary monitors need no logical-pixel translation. Desktop
/// shortcuts and tray icons are considered before ordinary windows; when a
/// shell layout cannot establish ownership, the result fails closed instead
/// of selecting Explorer's host process.
///
/// `exclude_process_id` refuses every window owned by that process. The
/// exclusion is by process rather than hwnd because the floating picker
/// cannot observe its own zgx native handles, and none of its windows are
/// ever a target — a release over the picker is an aborted drag even when
/// the picker overlaps the tray or the desktop.
pub fn resolve_hunter_target_at_point(
    x: i32,
    y: i32,
    exclude_process_id: u32,
    entries: &[InstallEntry],
) -> HunterPointTarget {
    use windows_sys::Win32::Foundation::POINT;
    use windows_sys::Win32::UI::WindowsAndMessaging::{GetWindowThreadProcessId, WindowFromPoint};

    // SAFETY: WindowFromPoint is a pure query used only to classify the drop
    // surface before the detailed target-specific resolution below.
    let point_hwnd = unsafe { WindowFromPoint(POINT { x, y }) };
    if point_hwnd.is_null() {
        return HunterPointTarget::Unresolved {
            reason: "no window at the drop point".into(),
        };
    }
    let mut point_process_id = 0u32;
    // SAFETY: point_process_id is a live stack out-parameter for the call.
    unsafe {
        GetWindowThreadProcessId(point_hwnd, &mut point_process_id);
    }
    if exclude_process_id != 0 && point_process_id == exclude_process_id {
        return HunterPointTarget::Unresolved {
            reason: "dropped on the picker itself — drag further".into(),
        };
    }
    match resolve_tray_icon_at_point(x, y, point_hwnd, entries) {
        TrayPointLookup::Resolved(identity) => {
            // A tray icon owned by the picker's own process is not a target
            // either; ownership crosses no process boundary here.
            if exclude_process_id != 0 && identity.process_id == exclude_process_id {
                return HunterPointTarget::Unresolved {
                    reason: "dropped on the picker itself — drag further".into(),
                };
            }
            return HunterPointTarget::Process(identity);
        }
        TrayPointLookup::NoIcon => {
            return HunterPointTarget::Unresolved {
                reason: "no notification-area icon at the drop point".into(),
            };
        }
        TrayPointLookup::Unsupported(reason) => {
            return HunterPointTarget::Unresolved { reason };
        }
        TrayPointLookup::NotTray => {}
    }
    match resolve_desktop_shortcut_at_point(x, y, entries) {
        Ok(Some(identity)) => return HunterPointTarget::Path(identity),
        Ok(None) => {}
        Err(reason) => return HunterPointTarget::Unresolved { reason },
    }
    // The process exclusion above already covers the window leg: the window
    // at the point is the same window this fallback resolves.
    resolve_window_at_point(x, y, 0, entries)
        .map(HunterPointTarget::Process)
        .unwrap_or(HunterPointTarget::Unresolved {
            reason: "no window at the drop point".into(),
        })
}

/// Resolve the visible window at physical screen point `(x, y)` to its process
/// and any matching installed product, using exactly the hunter identity
/// rules: the process executable path matches inventory install locations,
/// never the window title. `exclude_hwnd` skips the picker's own window so a
/// crosshair drop never resolves to the picker itself. Elevated or protected
/// process paths come back unknown rather than guessed — a safe unresolved
/// state is always honest.
pub fn resolve_window_at_point(
    x: i32,
    y: i32,
    exclude_hwnd: isize,
    entries: &[InstallEntry],
) -> Option<HunterWindowIdentity> {
    use windows_sys::Win32::Foundation::POINT;
    use windows_sys::Win32::UI::WindowsAndMessaging::{GetWindowThreadProcessId, WindowFromPoint};

    // SAFETY: WindowFromPoint is a pure query; the returned HWND is used only
    // for further queries within this synchronous call.
    let hwnd = unsafe { WindowFromPoint(POINT { x, y }) };
    if hwnd.is_null() || hwnd as isize == exclude_hwnd {
        return None;
    }
    let mut process_id = 0u32;
    // SAFETY: process_id is a live stack out-parameter for the synchronous call.
    unsafe {
        GetWindowThreadProcessId(hwnd, &mut process_id);
    }
    if process_id == 0 {
        return None;
    }
    let title = window_text_bounded(hwnd);
    let identity = process_identity(process_id);
    let process_path = identity.as_ref().map(|value| value.executable_path.clone());
    let creation_filetime = identity.map(|value| value.creation_filetime);
    let install_matches = process_path
        .as_deref()
        .map(|path| hunter_matches_for_path(path, entries))
        .unwrap_or_default();
    let ambiguous = install_matches.len() > 1;
    Some(HunterWindowIdentity {
        hwnd: hwnd as isize,
        title,
        target_kind: HunterTargetKind::Window,
        process_id,
        process_path,
        creation_filetime,
        install_matches,
        ambiguous,
    })
}

/// The physical cursor position and whether the left button is held, for the
/// picker's drag tracking. Polling is deliberate: the drag crosses windows
/// the picker does not own, so capture-based delivery cannot follow it.
pub fn cursor_position_and_button() -> (i32, i32, bool) {
    use windows_sys::Win32::Foundation::POINT;
    use windows_sys::Win32::UI::Input::KeyboardAndMouse::GetAsyncKeyState;
    use windows_sys::Win32::UI::WindowsAndMessaging::GetCursorPos;

    let mut point = POINT { x: 0, y: 0 };
    // SAFETY: both are pure queries writing only the stack point.
    unsafe {
        GetCursorPos(&mut point);
        let held = (GetAsyncKeyState(0x01) as u16 & 0x8000) != 0; // VK_LBUTTON
        (point.x, point.y, held)
    }
}

pub fn enumerate_hunter_window_identities(entries: &[InstallEntry]) -> Vec<HunterWindowIdentity> {
    let mut raw_windows: Vec<RawHunterWindow> = Vec::new();
    // SAFETY: the vector is live for the entire synchronous enumeration, and the
    // callback does not retain the pointer after `EnumWindows` returns.
    unsafe {
        windows_sys::Win32::UI::WindowsAndMessaging::EnumWindows(
            Some(enum_hunter_windows),
            (&mut raw_windows as *mut Vec<RawHunterWindow>)
                as windows_sys::Win32::Foundation::LPARAM,
        );
    }
    raw_windows
        .into_iter()
        .map(|window| {
            let identity = process_identity(window.process_id);
            let process_path = identity.as_ref().map(|value| value.executable_path.clone());
            let creation_filetime = identity.map(|value| value.creation_filetime);
            let install_matches = process_path
                .as_deref()
                .map(|path| hunter_matches_for_path(path, entries))
                .unwrap_or_default();
            HunterWindowIdentity {
                hwnd: window.hwnd,
                title: window.title,
                target_kind: HunterTargetKind::Window,
                process_id: window.process_id,
                process_path,
                creation_filetime,
                ambiguous: install_matches.len() > 1,
                install_matches,
            }
        })
        .collect()
}

#[derive(Clone, Debug, Eq, PartialEq, serde::Serialize)]
pub struct RunningProcess {
    pub process_id: u32,
    pub executable_name: String,
    pub executable_path: Option<String>,
}

fn process_snapshot_error_is_end(error: &std::io::Error) -> bool {
    error.raw_os_error() == Some(windows_sys::Win32::Foundation::ERROR_NO_MORE_FILES as i32)
}

#[cfg(feature = "test-process-enumeration-override")]
pub const TEST_RUNNING_PROCESSES_ENV: &str = "WCLEANER_TEST_RUNNING_PROCESSES";

#[cfg(feature = "test-process-enumeration-override")]
fn parse_test_running_processes(value: &str) -> Result<Vec<RunningProcess>, String> {
    value
        .split(';')
        .filter(|entry| !entry.trim().is_empty())
        .map(|entry| {
            let (process_id, executable_name) = entry.split_once(':').ok_or_else(|| {
                format!("test running-process entry must use pid:executable_name: {entry}")
            })?;
            let process_id = process_id.trim().parse::<u32>().map_err(|error| {
                format!("test running-process pid is invalid in {entry}: {error}")
            })?;
            let executable_name = executable_name.trim();
            if executable_name.is_empty() {
                return Err(format!(
                    "test running-process executable name is empty in {entry}"
                ));
            }
            Ok(RunningProcess {
                process_id,
                executable_name: executable_name.into(),
                executable_path: None,
            })
        })
        .collect()
}

#[cfg(feature = "test-process-enumeration-override")]
fn test_running_processes_override() -> Option<Result<Vec<RunningProcess>, String>> {
    let value = std::env::var_os(TEST_RUNNING_PROCESSES_ENV)?;
    Some(parse_test_running_processes(&value.to_string_lossy()))
}

pub fn try_enumerate_running_processes() -> Result<Vec<RunningProcess>, String> {
    try_enumerate_running_processes_matching(|_| true)
}

fn try_enumerate_running_processes_matching(
    matches: impl Fn(&str) -> bool,
) -> Result<Vec<RunningProcess>, String> {
    #[cfg(feature = "test-process-enumeration-override")]
    if let Some(processes) = test_running_processes_override() {
        return processes.map(|processes| {
            processes
                .into_iter()
                .filter(|process| matches(&process.executable_name))
                .collect()
        });
    }

    use windows_sys::Win32::System::Diagnostics::ToolHelp;
    // SAFETY: the snapshot handle is either invalid and rejected before use or
    // owned by this function and closed exactly once on every return path. The
    // PROCESSENTRY32W buffer is correctly sized, outlives each synchronous
    // ToolHelp call, and is reinitialized before reuse.
    unsafe {
        let snapshot = ToolHelp::CreateToolhelp32Snapshot(ToolHelp::TH32CS_SNAPPROCESS, 0);
        if snapshot.is_null() || snapshot == windows_sys::Win32::Foundation::INVALID_HANDLE_VALUE {
            return Err(format!(
                "process snapshot failed: {}",
                std::io::Error::last_os_error()
            ));
        }
        let close_snapshot = |handle| {
            windows_sys::Win32::Foundation::CloseHandle(handle);
        };
        let mut processes = Vec::new();
        let mut entry = ToolHelp::PROCESSENTRY32W {
            dwSize: std::mem::size_of::<ToolHelp::PROCESSENTRY32W>() as u32,
            ..Default::default()
        };
        if ToolHelp::Process32FirstW(snapshot, &mut entry) == 0 {
            let error = std::io::Error::last_os_error();
            close_snapshot(snapshot);
            if process_snapshot_error_is_end(&error) {
                return Ok(processes);
            }
            return Err(format!("process snapshot read failed: {error}"));
        }
        loop {
            let end = entry
                .szExeFile
                .iter()
                .position(|character| *character == 0)
                .unwrap_or(entry.szExeFile.len());
            let executable_name = String::from_utf16_lossy(&entry.szExeFile[..end]);
            if matches(&executable_name) {
                processes.push(RunningProcess {
                    process_id: entry.th32ProcessID,
                    executable_name,
                    executable_path: hunter_process_path(entry.th32ProcessID),
                });
            }
            entry = ToolHelp::PROCESSENTRY32W {
                dwSize: std::mem::size_of::<ToolHelp::PROCESSENTRY32W>() as u32,
                ..Default::default()
            };
            if ToolHelp::Process32NextW(snapshot, &mut entry) == 0 {
                let error = std::io::Error::last_os_error();
                close_snapshot(snapshot);
                if process_snapshot_error_is_end(&error) {
                    return Ok(processes);
                }
                return Err(format!("process snapshot iteration failed: {error}"));
            }
        }
    }
}

pub fn enumerate_running_processes() -> Vec<RunningProcess> {
    try_enumerate_running_processes().unwrap_or_default()
}

pub fn try_browser_processes_running(
    browser: &wcleaner_browser::BrowserKind,
) -> Result<Vec<RunningProcess>, String> {
    let executable = match browser {
        wcleaner_browser::BrowserKind::Chrome => "chrome.exe",
        wcleaner_browser::BrowserKind::Edge => "msedge.exe",
        wcleaner_browser::BrowserKind::Firefox => "firefox.exe",
        wcleaner_browser::BrowserKind::Opera => "opera.exe",
        wcleaner_browser::BrowserKind::InternetExplorer => "iexplore.exe",
    };
    try_enumerate_running_processes_matching(|name| name.eq_ignore_ascii_case(executable))
}

pub fn browser_processes_running(browser: &wcleaner_browser::BrowserKind) -> Vec<RunningProcess> {
    try_browser_processes_running(browser).unwrap_or_default()
}

#[derive(Clone, Debug, serde::Serialize)]
pub struct VolumeSpaceInfo {
    pub drive_root: String,
    pub drive_type: String,
    pub free_bytes: u64,
    pub total_bytes: u64,
}

#[derive(Clone, Debug, Eq, PartialEq, serde::Serialize)]
pub struct SecureErasureDeviceInfo {
    pub drive_root: String,
    pub drive_type: String,
}

#[derive(Clone, Debug, Eq, PartialEq, thiserror::Error)]
pub enum SecureErasureTargetError {
    #[error("secure erasure of Windows system paths is forbidden")]
    WindowsSystemPath,
    #[error("secure erasure of redirected/network paths is forbidden")]
    RedirectedPath,
    #[error("secure erasure of user data requires an explicitly approved user-data operation")]
    UserDataApprovalRequired,
    #[error(
        "secure erasure of a volume root is forbidden; select a specific disposable file or folder"
    )]
    VolumeRoot,
    #[error(
        "secure erasure target path is ambiguous; use a canonical absolute drive-letter path without dot segments, alternate-stream separators, trailing dot/space components, or reserved device names"
    )]
    AmbiguousPath,
    #[error("secure erasure target device type is ambiguous or unavailable: {0}")]
    AmbiguousDevice(String),
    #[error("secure erasure target device type {0} is unsupported")]
    UnsupportedDevice(String),
    #[error("secure erasure target ancestry could not be validated: {0}")]
    TargetProbeFailed(String),
}

fn normalized_drive_root(drive_root: &str) -> Result<String, String> {
    let normalized = drive_root.trim_end_matches('\\').to_ascii_lowercase();
    if normalized.len() != 2
        || !normalized.ends_with(':')
        || !normalized
            .chars()
            .next()
            .is_some_and(|c| c.is_ascii_alphabetic())
    {
        return Err(format!(
            "drive root must be a simple drive letter like C:, got {drive_root:?}"
        ));
    }
    Ok(normalized.to_string())
}

fn drive_type_for_root(drive_root: &str) -> Result<(String, &'static str), String> {
    use windows_sys::Win32::Storage::FileSystem::GetDriveTypeW;

    let normalized = normalized_drive_root(drive_root)?;
    let root_text = format!("{normalized}\\");
    let wide: Vec<u16> = root_text.encode_utf16().chain(std::iter::once(0)).collect();
    // SAFETY: `wide` is a null-terminated UTF-16 buffer that outlives the
    // synchronous call.
    let drive_type = unsafe { GetDriveTypeW(wide.as_ptr()) };
    let type_name = match drive_type {
        0 => "unknown",
        1 => "invalid",
        2 => "removable",
        3 => "fixed",
        4 => "network",
        5 => "cdrom",
        6 => "ramdisk",
        other => return Err(format!("unrecognized drive type {other}")),
    };
    if type_name == "invalid" || type_name == "unknown" {
        return Err(format!("drive {normalized} is not a valid volume"));
    }
    Ok((normalized, type_name))
}

fn dos_device_mapping(drive_root: &str) -> Result<String, String> {
    use windows_sys::Win32::Storage::FileSystem::QueryDosDeviceW;

    let normalized = normalized_drive_root(drive_root)?;
    let name_wide = normalized
        .encode_utf16()
        .chain(std::iter::once(0))
        .collect::<Vec<_>>();
    let mut target = vec![0u16; 1024];
    // SAFETY: `name_wide` is null-terminated UTF-16 and `target` is writable
    // for the exact element capacity passed to the synchronous API. Only the
    // first null-terminated returned string is read.
    let length = unsafe { QueryDosDeviceW(name_wide.as_ptr(), target.as_mut_ptr(), 1024) };
    if length == 0 || length as usize >= target.len() {
        return Err(format!(
            "drive device mapping for {normalized} is unavailable"
        ));
    }
    let raw = &target[..length as usize];
    let end = raw.iter().position(|unit| *unit == 0).unwrap_or(raw.len());
    let mapping = String::from_utf16_lossy(&raw[..end]).to_ascii_lowercase();
    if mapping.is_empty() {
        Err(format!(
            "drive device mapping for {normalized} is unavailable"
        ))
    } else {
        Ok(mapping)
    }
}

fn windows_directory_path() -> Option<String> {
    use windows::Win32::System::SystemInformation::GetWindowsDirectoryW;

    let mut buffer = [0u16; 1024];
    // SAFETY: `buffer` is valid writable UTF-16 storage whose exact length is
    // passed to the API; only the returned in-bounds initialized prefix is read.
    let length = unsafe { GetWindowsDirectoryW(Some(&mut buffer)) } as usize;
    if length == 0 || length >= buffer.len() {
        None
    } else {
        Some(String::from_utf16_lossy(&buffer[..length]))
    }
}

fn normalized_same_or_child(path: &str, root: &str) -> bool {
    let path = wcleaner_core::normalize_path(path);
    let root = wcleaner_core::normalize_path(root);
    !root.is_empty() && (path == root || path.starts_with(&format!("{root}\\")))
}

fn long_path_name(path: &std::path::Path) -> Option<std::path::PathBuf> {
    use std::os::windows::ffi::{OsStrExt, OsStringExt};
    use windows_sys::Win32::Storage::FileSystem::GetLongPathNameW;

    let input = path
        .as_os_str()
        .encode_wide()
        .chain(std::iter::once(0))
        .collect::<Vec<_>>();
    let mut stack_buffer = [0u16; 1024];
    // SAFETY: `input` is null-terminated UTF-16 and `stack_buffer` is writable
    // for the exact element capacity passed to the synchronous API. Only the
    // returned in-bounds initialized prefix is read.
    let length = unsafe {
        GetLongPathNameW(
            input.as_ptr(),
            stack_buffer.as_mut_ptr(),
            stack_buffer.len() as u32,
        )
    };
    if length == 0 {
        return None;
    }
    if (length as usize) < stack_buffer.len() {
        return Some(std::path::PathBuf::from(std::ffi::OsString::from_wide(
            &stack_buffer[..length as usize],
        )));
    }
    let mut grown = vec![0u16; length as usize + 1];
    // SAFETY: `input` is null-terminated UTF-16 and `grown` is writable for
    // the exact element capacity passed to the synchronous API.
    let length =
        unsafe { GetLongPathNameW(input.as_ptr(), grown.as_mut_ptr(), grown.len() as u32) };
    if length == 0 || length as usize >= grown.len() {
        None
    } else {
        Some(std::path::PathBuf::from(std::ffi::OsString::from_wide(
            &grown[..length as usize],
        )))
    }
}

fn secure_erasure_long_path_identity(
    path: &std::path::Path,
) -> Result<String, SecureErasureTargetError> {
    let mut missing_components = Vec::new();
    let mut cursor = path.to_path_buf();
    loop {
        match std::fs::symlink_metadata(&cursor) {
            Ok(metadata) if metadata_is_reparse_point(&metadata) => {
                return Ok(path.display().to_string());
            }
            Ok(_) => {
                let mut long = if cursor.parent().is_none() {
                    cursor.clone()
                } else {
                    let Some(long) = long_path_name(&cursor) else {
                        return Err(SecureErasureTargetError::TargetProbeFailed(format!(
                            "long-path resolution failed for {}",
                            cursor.display()
                        )));
                    };
                    long
                };
                for component in missing_components.iter().rev() {
                    long.push(component);
                }
                return long.into_os_string().into_string().map_err(|_| {
                    SecureErasureTargetError::TargetProbeFailed(
                        "resolved long path is not valid Unicode".into(),
                    )
                });
            }
            Err(error) if error.kind() == std::io::ErrorKind::NotFound => {
                let Some(component) = cursor.file_name().map(|name| name.to_os_string()) else {
                    return Err(SecureErasureTargetError::TargetProbeFailed(format!(
                        "no existing ancestor found for {}",
                        path.display()
                    )));
                };
                missing_components.push(component);
                if !cursor.pop() {
                    return Err(SecureErasureTargetError::TargetProbeFailed(format!(
                        "no existing ancestor found for {}",
                        path.display()
                    )));
                }
            }
            Err(error) => {
                return Err(SecureErasureTargetError::TargetProbeFailed(format!(
                    "metadata probe failed for {}: {error}",
                    cursor.display()
                )));
            }
        }
    }
}

fn invalid_secure_erasure_component(component: &str) -> bool {
    if component.is_empty()
        || component == "."
        || component == ".."
        || component.encode_utf16().count() > 255
        || component.ends_with(['.', ' '])
        || component.chars().any(|character| {
            character.is_control() || matches!(character, '<' | '>' | '"' | '|' | '?' | '*' | ':')
        })
    {
        return true;
    }
    let stem = component.split('.').next().unwrap_or(component);
    matches!(
        stem.to_ascii_uppercase().as_str(),
        "CON"
            | "PRN"
            | "AUX"
            | "NUL"
            | "COM1"
            | "COM2"
            | "COM3"
            | "COM4"
            | "COM5"
            | "COM6"
            | "COM7"
            | "COM8"
            | "COM9"
            | "LPT1"
            | "LPT2"
            | "LPT3"
            | "LPT4"
            | "LPT5"
            | "LPT6"
            | "LPT7"
            | "LPT8"
            | "LPT9"
    )
}

fn secure_erasure_user_data_path(path: &str) -> bool {
    let normalized = wcleaner_core::normalize_path(path);
    ["documents", "desktop", "downloads"].iter().any(|name| {
        normalized.contains(&format!("\\{name}\\")) || normalized.ends_with(&format!("\\{name}"))
    })
}

fn metadata_is_reparse_point(metadata: &std::fs::Metadata) -> bool {
    const FILE_ATTRIBUTE_REPARSE_POINT: u32 = 0x400;
    use std::os::windows::fs::MetadataExt as _;
    metadata.file_type().is_symlink()
        || metadata.file_attributes() & FILE_ATTRIBUTE_REPARSE_POINT != 0
}

fn reparse_point_in_path_ancestry(path: &std::path::Path) -> std::io::Result<bool> {
    let ancestors = path.ancestors().skip(1).collect::<Vec<_>>();
    for ancestor in ancestors.into_iter().rev() {
        if ancestor.parent().is_none() {
            continue;
        }
        match std::fs::symlink_metadata(ancestor) {
            Ok(metadata) if metadata_is_reparse_point(&metadata) => return Ok(true),
            Ok(_) => {}
            Err(error) if error.kind() == std::io::ErrorKind::NotFound => {}
            Err(error) => return Err(error),
        }
    }
    Ok(false)
}

/// Link-aware absence probe for secure erasure. Unlike `Path::exists`, this
/// does not follow reparse points or symlinks, so a dangling link is still
/// treated as an existing redirected target for `inspect_secure_erasure_target`
/// to reject rather than as a successful no-op.
pub fn secure_erasure_target_is_absent(path: &std::path::Path) -> std::io::Result<bool> {
    match std::fs::symlink_metadata(path) {
        Ok(_) => Ok(false),
        Err(error) if error.kind() == std::io::ErrorKind::NotFound => Ok(true),
        Err(error) => Err(error),
    }
}

/// Validate the path shape, protected-root policy, and local volume type for a
/// secure-erasure target. This probe is read-only and deliberately fails closed:
/// fixed, removable, and RAM-disk volumes may be reviewed, while network,
/// redirected, unknown, invalid, or otherwise unsupported devices are refused.
pub fn validate_secure_erasure_target(
    path: &str,
    allow_user_data: bool,
) -> Result<SecureErasureDeviceInfo, SecureErasureTargetError> {
    let normalized = path.replace('/', "\\");
    if normalized.is_empty() || normalized.contains('\0') {
        return Err(SecureErasureTargetError::AmbiguousPath);
    }
    if normalized.starts_with("\\\\") {
        return Err(SecureErasureTargetError::RedirectedPath);
    }
    if normalized.starts_with('\\') {
        return Err(SecureErasureTargetError::AmbiguousPath);
    }

    let mut characters = normalized.chars();
    let drive_letter = characters.next().unwrap_or_default();
    let colon = characters.next().unwrap_or_default();
    let separator = characters.next().unwrap_or_default();
    if !drive_letter.is_ascii_alphabetic() || colon != ':' || separator != '\\' {
        return Err(SecureErasureTargetError::AmbiguousPath);
    }
    if normalized.trim_end_matches('\\').len() == 2 {
        return Err(SecureErasureTargetError::VolumeRoot);
    }
    if normalized[3..]
        .split('\\')
        .any(invalid_secure_erasure_component)
    {
        return Err(SecureErasureTargetError::AmbiguousPath);
    }
    let drive_root = format!("{}:", drive_letter.to_ascii_uppercase());
    let (drive_root, drive_type) =
        drive_type_for_root(&drive_root).map_err(SecureErasureTargetError::AmbiguousDevice)?;
    let device = match drive_type {
        "fixed" | "removable" | "ramdisk" => SecureErasureDeviceInfo {
            drive_root,
            drive_type: drive_type.into(),
        },
        "network" => return Err(SecureErasureTargetError::RedirectedPath),
        other => {
            return Err(SecureErasureTargetError::UnsupportedDevice(
                other.to_string(),
            ));
        }
    };
    let device_mapping = dos_device_mapping(&device.drive_root)
        .map_err(SecureErasureTargetError::AmbiguousDevice)?;
    if device_mapping.starts_with("\\??\\")
        || device_mapping.starts_with("\\device\\lanmanredirector")
        || device_mapping.starts_with("\\device\\mup")
    {
        return Err(SecureErasureTargetError::RedirectedPath);
    }

    let path_object = std::path::Path::new(&normalized);
    if reparse_point_in_path_ancestry(path_object)
        .map_err(|error| SecureErasureTargetError::TargetProbeFailed(error.to_string()))?
    {
        return Err(SecureErasureTargetError::RedirectedPath);
    }
    let identity = secure_erasure_long_path_identity(path_object)?;
    let windows_root = windows_directory_path().ok_or_else(|| {
        SecureErasureTargetError::TargetProbeFailed(
            "Windows directory could not be resolved".into(),
        )
    })?;
    if normalized_same_or_child(&identity, &windows_root) {
        return Err(SecureErasureTargetError::WindowsSystemPath);
    }

    match wcleaner_core::evaluate_path(&identity, &[]) {
        wcleaner_core::PathDisposition::ReviewOnly(
            wcleaner_core::ProtectionReason::WindowsRoot,
        ) => return Err(SecureErasureTargetError::WindowsSystemPath),
        wcleaner_core::PathDisposition::ReviewOnly(
            wcleaner_core::ProtectionReason::RedirectedPath,
        ) => return Err(SecureErasureTargetError::RedirectedPath),
        wcleaner_core::PathDisposition::ReviewOnly(
            wcleaner_core::ProtectionReason::UserDocuments,
        ) if !allow_user_data => {
            return Err(SecureErasureTargetError::UserDataApprovalRequired);
        }
        _ => {}
    }
    if !allow_user_data && secure_erasure_user_data_path(&identity) {
        return Err(SecureErasureTargetError::UserDataApprovalRequired);
    }
    Ok(device)
}

/// Read-only volume identity and free-space probe used by free-space privacy
/// wipe planning. Network volumes are never supported for wiping; removable
/// media require explicit opt-in because validation targets disposable fixed
/// volumes only.
pub fn volume_space_info(drive_root: &str) -> Result<VolumeSpaceInfo, String> {
    use windows_sys::Win32::Storage::FileSystem::GetDiskFreeSpaceExW;

    let (normalized, type_name) = drive_type_for_root(drive_root)?;
    if matches!(type_name, "fixed" | "removable") {
        let device_mapping = dos_device_mapping(&normalized)?;
        if device_mapping.starts_with("\\??\\")
            || device_mapping.starts_with("\\device\\lanmanredirector")
            || device_mapping.starts_with("\\device\\mup")
        {
            return Err(format!(
                "drive {normalized} is a redirected or substituted device alias; select the backing volume root explicitly"
            ));
        }
    }
    let root_text = format!("{normalized}\\");
    let wide: Vec<u16> = root_text.encode_utf16().chain(std::iter::once(0)).collect();
    let mut free_bytes: u64 = 0;
    let mut total_bytes: u64 = 0;
    let mut total_free: u64 = 0;
    // SAFETY: `wide` is a null-terminated UTF-16 buffer that outlives the
    // synchronous call, and the three output pointers reference valid writable
    // u64 values.
    let ok = unsafe {
        GetDiskFreeSpaceExW(
            wide.as_ptr(),
            &mut free_bytes as *mut u64 as *mut _,
            &mut total_bytes as *mut u64 as *mut _,
            &mut total_free as *mut u64 as *mut _,
        )
    };
    if ok == 0 {
        return Err(format!(
            "GetDiskFreeSpaceExW failed for {normalized}: {}",
            std::io::Error::last_os_error()
        ));
    }
    Ok(VolumeSpaceInfo {
        drive_root: normalized.to_string(),
        drive_type: type_name.to_string(),
        free_bytes,
        total_bytes,
    })
}

pub const FREE_SPACE_WIPE_HONEST_LIMITATIONS: [&str; 5] = [
    "overwriting free space is not a physical erasure guarantee on SSD, flash, copy-on-write, or wear-leveled media",
    "volume snapshots, shadow copies, backups, and filesystem journaling may retain copies of previously deleted data",
    "this tool never deletes live files; it only allocates and overwrites currently unallocated space",
    "concurrent system writes can change free space even while this tool enforces its own margin decisions",
    "cancellation and later runs attempt to recover temporary fill space; cleanup failures are reported rather than hidden",
];

#[derive(Clone, Debug, Eq, PartialEq, serde::Serialize, serde::Deserialize)]
pub struct FreeSpaceWipeOptions {
    pub drive: String,
    pub passes: u32,
    pub max_fill_bytes: Option<u64>,
    pub min_free_bytes: u64,
    pub allow_removable: bool,
}

fn free_space_wipe_mutex_name(drive_root: &str) -> String {
    let normalized = drive_root.trim_end_matches('\\').to_ascii_lowercase();
    format!(
        "Global\\WCleanerFreeSpaceWipe-{}",
        wcleaner_core::stable_hex_digest(normalized.as_bytes())
    )
}

fn strict_wipe_fill_file_name(name: &str) -> bool {
    let Some(body) = name
        .strip_prefix("WipeFill-")
        .and_then(|name| name.strip_suffix(".tmp"))
    else {
        return false;
    };
    let mut parts = body.split('-');
    let pid = parts.next().unwrap_or_default();
    let pass = parts.next().unwrap_or_default();
    let canonical_pid = pid
        .parse::<u32>()
        .is_ok_and(|value| value != 0 && value.to_string() == pid);
    let canonical_pass = pass
        .parse::<u32>()
        .is_ok_and(|value| (1..=3).contains(&value) && value.to_string() == pass);
    parts.next().is_none() && canonical_pid && canonical_pass
}

fn open_free_space_wipe_workspace_guard(
    wipe_dir: &std::path::Path,
) -> Result<std::fs::File, String> {
    use std::os::windows::fs::{MetadataExt, OpenOptionsExt};
    use windows_sys::Win32::Storage::FileSystem::{
        FILE_ATTRIBUTE_DIRECTORY, FILE_ATTRIBUTE_REPARSE_POINT, FILE_FLAG_BACKUP_SEMANTICS,
        FILE_FLAG_OPEN_REPARSE_POINT, FILE_LIST_DIRECTORY, FILE_READ_ATTRIBUTES, FILE_SHARE_READ,
        FILE_SHARE_WRITE,
    };

    let handle = std::fs::OpenOptions::new()
        .access_mode(FILE_LIST_DIRECTORY | FILE_READ_ATTRIBUTES)
        .share_mode(FILE_SHARE_READ | FILE_SHARE_WRITE)
        .custom_flags(FILE_FLAG_BACKUP_SEMANTICS | FILE_FLAG_OPEN_REPARSE_POINT)
        .open(wipe_dir)
        .map_err(|error| {
            format!(
                "cannot open wipe workspace {} without redirection: {error}",
                wipe_dir.display()
            )
        })?;
    let attributes = handle
        .metadata()
        .map_err(|error| {
            format!(
                "cannot inspect wipe workspace {}: {error}",
                wipe_dir.display()
            )
        })?
        .file_attributes();
    if attributes & FILE_ATTRIBUTE_REPARSE_POINT != 0 {
        return Err(format!(
            "wipe workspace {} is a link or reparse point; refusing redirected temporary storage",
            wipe_dir.display()
        ));
    }
    if attributes & FILE_ATTRIBUTE_DIRECTORY == 0 {
        return Err(format!(
            "wipe workspace {} is not a directory; refusing ambiguous temporary storage",
            wipe_dir.display()
        ));
    }
    Ok(handle)
}

fn prepare_free_space_wipe_workspace(wipe_dir: &std::path::Path) -> Result<std::fs::File, String> {
    match std::fs::symlink_metadata(wipe_dir) {
        Ok(_) => {}
        Err(error) if error.kind() == std::io::ErrorKind::NotFound => {
            if let Err(error) = std::fs::create_dir(wipe_dir)
                && error.kind() != std::io::ErrorKind::AlreadyExists
            {
                return Err(format!(
                    "cannot create wipe workspace {}: {error}; elevation may be required for the volume root",
                    wipe_dir.display()
                ));
            }
        }
        Err(error) => {
            return Err(format!(
                "cannot inspect wipe workspace {} before use: {error}",
                wipe_dir.display()
            ));
        }
    }
    open_free_space_wipe_workspace_guard(wipe_dir)
}

pub fn wipe_free_space_volume(
    options: &FreeSpaceWipeOptions,
    emit_progress: &mut dyn FnMut(serde_json::Value),
    should_cancel: &mut dyn FnMut() -> bool,
) -> Result<serde_json::Value, String> {
    if !(1..=3).contains(&options.passes) {
        return Err("free-space wipe pass count must be between 1 and 3".into());
    }
    let info = volume_space_info(&options.drive)?;
    match info.drive_type.as_str() {
        "fixed" => {}
        "removable" if options.allow_removable => {}
        other => {
            return Err(format!(
                "free-space wiping is supported only on fixed volumes (or removable media with explicit approval); {} is {}",
                options.drive, other
            ));
        }
    }
    if options.min_free_bytes == 0 {
        return Err(
            "minimum free margin must be positive so the volume is never filled completely".into(),
        );
    }
    if info.free_bytes < options.min_free_bytes.saturating_mul(2) {
        return Err(format!(
            "insufficient free space: {} bytes free but at least twice the {} byte margin is required",
            info.free_bytes, options.min_free_bytes
        ));
    }
    // Concurrent wipes on one volume each assume they own the full free-space
    // margin, so together they can overfill the volume or delete one another's
    // active fill files during stale-workspace recovery. The kernel object is
    // process-liveness exact and disappears after crash or power loss without
    // stale lock-file recovery ambiguity.
    let mutex_name = free_space_wipe_mutex_name(&info.drive_root);
    let _volume_wipe_mutex = match RecoveryMutex::try_acquire(&mutex_name)? {
        Some(mutex) => mutex,
        None => {
            return Err(format!(
                "another live free-space wipe already owns volume {}",
                info.drive_root
            ));
        }
    };
    let wipe_dir =
        std::path::PathBuf::from(format!("{}\\", info.drive_root)).join("WCleanerWipeTemp");
    let _workspace_guard = prepare_free_space_wipe_workspace(&wipe_dir)?;
    let mut recovered_bytes = 0u64;
    let mut skipped_ambiguous_workspace_entries = 0u64;
    let entries = std::fs::read_dir(&wipe_dir).map_err(|error| {
        format!(
            "cannot review wipe workspace {} before mutation: {error}",
            wipe_dir.display()
        )
    })?;
    for entry in entries {
        let entry = entry.map_err(|error| {
            format!(
                "cannot enumerate wipe workspace {} before mutation: {error}",
                wipe_dir.display()
            )
        })?;
        let name = entry.file_name().to_string_lossy().to_string();
        let has_fill_shape = name.starts_with("WipeFill-") && name.ends_with(".tmp");
        if !has_fill_shape {
            continue;
        }
        if !strict_wipe_fill_file_name(&name) {
            skipped_ambiguous_workspace_entries += 1;
            continue;
        }
        let metadata = std::fs::symlink_metadata(entry.path()).map_err(|error| {
            format!(
                "cannot inspect possible stale fill file {}: {error}",
                entry.path().display()
            )
        })?;
        use std::os::windows::fs::MetadataExt;
        let is_plain_file = metadata.file_type().is_file()
            && metadata.file_attributes()
                & windows_sys::Win32::Storage::FileSystem::FILE_ATTRIBUTE_REPARSE_POINT
                == 0;
        if !is_plain_file {
            skipped_ambiguous_workspace_entries += 1;
            continue;
        }
        recovered_bytes += metadata.len();
        std::fs::remove_file(entry.path()).map_err(|error| {
            format!(
                "cannot recover stale fill file {}: {error}",
                entry.path().display()
            )
        })?;
    }
    let chunk = vec![0u8; 8 * 1024 * 1024];
    let started = std::time::Instant::now();
    emit_progress(serde_json::json!({
        "type": "wipe_started",
        "drive": info.drive_root,
        "drive_type": info.drive_type,
        "passes": options.passes,
        "free_bytes": info.free_bytes,
        "minimum_free_bytes": options.min_free_bytes,
        "recovered_stale_bytes": recovered_bytes,
        "skipped_ambiguous_workspace_entries": skipped_ambiguous_workspace_entries,
    }));
    let mut pass_reports = Vec::new();
    let mut cancelled = false;
    'passes: for pass in 1..=options.passes {
        let fill_path = wipe_dir.join(format!("WipeFill-{}-{pass}.tmp", std::process::id()));
        emit_progress(serde_json::json!({
            "type": "pass_started",
            "drive": info.drive_root,
            "pass": pass,
            "passes": options.passes,
        }));
        let mut written = 0u64;
        let mut fill_file_created = false;
        let mut last_progress = std::time::Instant::now();
        let outcome = (|| -> Result<String, String> {
            if should_cancel() {
                return Err("cancelled".to_string());
            }
            use std::os::windows::fs::OpenOptionsExt;
            let mut file = std::fs::OpenOptions::new()
                .write(true)
                .create_new(true)
                .share_mode(0)
                .open(&fill_path)
                .map_err(|error| format!("cannot create fill file exclusively: {error}"))?;
            fill_file_created = true;
            let write_outcome = loop {
                if should_cancel() {
                    break Err("cancelled".to_string());
                }
                let current =
                    volume_space_info(&info.drive_root).map_err(|error| error.to_string())?;
                let headroom = current.free_bytes.saturating_sub(options.min_free_bytes);
                if options.max_fill_bytes.is_some_and(|cap| written >= cap) {
                    break Ok("test-cap-reached".to_string());
                }
                if headroom == 0 {
                    break Ok("margin-reached".to_string());
                }
                let remaining_cap = options
                    .max_fill_bytes
                    .map(|cap| cap.saturating_sub(written))
                    .unwrap_or(u64::MAX);
                let write_len = headroom.min(remaining_cap).min(chunk.len() as u64);
                if write_len == 0 {
                    break Ok("margin-reached".to_string());
                }
                use std::io::Write;
                if let Err(error) =
                    file.write_all(&chunk[..usize::try_from(write_len).unwrap_or(chunk.len())])
                {
                    break Err(format!("write failed: {error}"));
                }
                written += write_len;
                if written == write_len || last_progress.elapsed().as_millis() >= 250 {
                    emit_progress(serde_json::json!({
                        "type": "pass_progress",
                        "drive": info.drive_root,
                        "pass": pass,
                        "passes": options.passes,
                        "written_bytes": written,
                        "estimated_free_bytes": current.free_bytes.saturating_sub(write_len),
                    }));
                    last_progress = std::time::Instant::now();
                }
            };
            match write_outcome {
                Ok(reason) => file
                    .sync_data()
                    .map_err(|error| format!("flush before fill-file removal failed: {error}"))
                    .map(|()| reason),
                Err(error) => Err(error),
            }
        })();
        let removal_error = if fill_file_created {
            std::fs::remove_file(&fill_path).err()
        } else {
            None
        };
        let outcome = match (outcome, removal_error) {
            (outcome, None) => outcome,
            (Ok(reason), Some(error)) => Err(format!(
                "fill-file removal after pass outcome {reason} failed: {error}"
            )),
            (Err(operation_error), Some(removal_error)) => Err(format!(
                "{operation_error}; fill-file removal also failed: {removal_error}"
            )),
        };
        match outcome {
            Ok(reason) => {
                emit_progress(serde_json::json!({
                    "type": "pass_finished",
                    "drive": info.drive_root,
                    "pass": pass,
                    "passes": options.passes,
                    "written_bytes": written,
                    "stop_reason": reason,
                }));
                pass_reports.push(serde_json::json!({
                    "pass": pass,
                    "written_bytes": written,
                    "stop_reason": reason,
                }));
            }
            Err(error) if error == "cancelled" => {
                emit_progress(serde_json::json!({
                    "type": "pass_finished",
                    "drive": info.drive_root,
                    "pass": pass,
                    "passes": options.passes,
                    "written_bytes": written,
                    "stop_reason": "cancelled",
                }));
                pass_reports.push(serde_json::json!({
                    "pass": pass,
                    "written_bytes": written,
                    "stop_reason": "cancelled",
                }));
                cancelled = true;
                break 'passes;
            }
            Err(error) => {
                emit_progress(serde_json::json!({
                    "type": "pass_failed",
                    "drive": info.drive_root,
                    "pass": pass,
                    "passes": options.passes,
                    "written_bytes": written,
                    "error": error,
                }));
                return Err(format!("pass {pass} failed after {written} bytes: {error}"));
            }
        }
    }
    drop(_workspace_guard);
    let workspace_cleanup_error = std::fs::remove_dir(&wipe_dir)
        .err()
        .map(|error| error.to_string());
    Ok(serde_json::json!({
        "drive": info.drive_root,
        "drive_type": info.drive_type,
        "cancelled": cancelled,
        "passes": pass_reports,
        "recovered_stale_bytes": recovered_bytes,
        "skipped_ambiguous_workspace_entries": skipped_ambiguous_workspace_entries,
        "workspace_removed": workspace_cleanup_error.is_none(),
        "workspace_cleanup_error": workspace_cleanup_error,
        "duration_seconds": started.elapsed().as_secs(),
        "honest_limitations": FREE_SPACE_WIPE_HONEST_LIMITATIONS,
    }))
}

pub fn free_space_wipe_state_paths(operation_id: &str) -> (std::path::PathBuf, std::path::PathBuf) {
    let digest = wcleaner_core::stable_hex_digest(operation_id.as_bytes());
    (
        std::env::temp_dir().join(format!("wcleaner-wipe-{digest}-cancel")),
        std::env::temp_dir().join(format!("wcleaner-wipe-{digest}-progress.ndjson")),
    )
}

#[cfg(test)]
#[test]
fn service_addition_validation_rejects_bad_input() {
    let temp = tempfile::tempdir().unwrap();
    let binary = temp.path().join("svc.exe");
    std::fs::write(&binary, b"fixture").unwrap();
    let binary = binary.display().to_string();
    validate_service_addition_input("fixture-svc", "Fixture Service", &binary, 3).unwrap();
    for (name, display, path, start) in [
        ("", "Fixture Service", binary.as_str(), 3u32),
        ("bad/name", "Fixture Service", binary.as_str(), 3),
        ("fixture-svc", "", binary.as_str(), 3),
        ("fixture-svc", "Fixture Service", "relative.exe", 3),
        ("fixture-svc", "Fixture Service", binary.as_str(), 0),
        ("fixture-svc", "Fixture Service", binary.as_str(), 5),
    ] {
        assert!(
            validate_service_addition_input(name, display, path, start).is_err(),
            "accepted name={name:?} display={display:?} path={path:?} start={start}"
        );
    }
    let protected = validate_service_addition_input("EventLog", "x", &binary, 3);
    assert!(protected.unwrap_err().contains("protected"));
}

#[cfg(test)]
#[test]
fn shortcut_creation_roundtrips_in_tempdir_and_rejects_overwrite() {
    let temp = tempfile::tempdir().unwrap();
    let target = temp.path().join("fixture-target.exe");
    std::fs::write(&target, b"not a real executable but a file").unwrap();
    let link = temp.path().join("Fixture Link.lnk");
    create_shortcut_link(
        &link.display().to_string(),
        &target.display().to_string(),
        "--fixture-arg",
    )
    .unwrap();
    assert!(link.is_file());
    assert!(std::fs::metadata(&link).unwrap().len() > 0);
    let resolved = std::path::PathBuf::from(resolve_shortcut_target(&link).unwrap());
    assert_eq!(
        std::fs::canonicalize(resolved).unwrap(),
        std::fs::canonicalize(&target).unwrap()
    );
    let overwrite = create_shortcut_link(
        &link.display().to_string(),
        &target.display().to_string(),
        "",
    );
    assert!(overwrite.unwrap_err().contains("already exists"));
}

#[test]
fn shortcut_creation_rejects_missing_target_and_bad_names() {
    let temp = tempfile::tempdir().unwrap();
    let link = temp.path().join("x.lnk");
    let missing = temp.path().join("missing.exe");
    assert!(
        validate_shortcut_creation_input(
            &link.display().to_string(),
            &missing.display().to_string(),
            ""
        )
        .unwrap_err()
        .contains("does not exist")
    );
    for bad in [
        "",
        &"a".repeat(200),
        "bad/name",
        "bad\name",
        " trailing ",
        "dot.",
    ] {
        assert!(valid_startup_link_name(bad).is_err(), "accepted {bad:?}");
    }
    valid_startup_link_name("Fixture Tool").unwrap();
}
#[cfg(test)]
mod tests {
    #[test]
    fn free_space_wipe_volume_mutex_is_exclusive_and_released() {
        let name = free_space_wipe_mutex_name("WCTEST0:");
        let first = RecoveryMutex::try_acquire(&name).unwrap().unwrap();
        assert!(RecoveryMutex::try_acquire(&name).unwrap().is_none());
        drop(first);
        assert!(RecoveryMutex::try_acquire(&name).unwrap().is_some());
    }
    use super::*;

    #[test]
    fn dedupe_preserves_side_by_side_versions() {
        let base = InstallEntry {
            stable_id: "1".into(),
            display_name: "Fixture".into(),
            version: Some("1.0".into()),
            publisher: None,
            install_location: None,
            uninstall_command: None,
            quiet_uninstall_command: None,
            registry_key: None,
            product_id: None,
            owner_sid: None,
            registry_view: Some(RegistryView::X64),
            account_scope: AccountScope::Machine,
            kind: InstallKind::Exe,
            size_bytes: None,
            system_component: false,
            hidden: false,
        };
        let mut newer = base.clone();
        newer.version = Some("2.0".into());
        let mut entries = vec![base, newer];
        dedupe_entries(&mut entries);
        assert_eq!(entries.len(), 2);
    }

    #[test]
    fn merge_combines_registry_and_msi_product_metadata() {
        let mut registry = InstallEntry {
            stable_id: "registry".into(),
            display_name: "Fixture".into(),
            version: Some("1.0".into()),
            publisher: None,
            install_location: None,
            uninstall_command: Some("msiexec.exe /x{PRODUCT}".into()),
            quiet_uninstall_command: None,
            registry_key: Some(r"HKLM\Software\Fixture".into()),
            product_id: Some("{PRODUCT}".into()),
            owner_sid: None,
            registry_view: Some(RegistryView::X64),
            account_scope: AccountScope::Machine,
            kind: InstallKind::Msi,
            size_bytes: Some(1024),
            system_component: false,
            hidden: false,
        };
        let mut msi = registry.clone();
        msi.stable_id = "msi".into();
        msi.publisher = Some("Fixture Publisher".into());
        msi.install_location = Some(r"C:\Program Files\Fixture".into());
        msi.registry_key = None;
        msi.registry_view = None;
        msi.size_bytes = None;
        let mut entries = vec![registry.clone(), msi];
        dedupe_entries(&mut entries);
        assert_eq!(entries.len(), 1);
        registry.publisher = Some("Fixture Publisher".into());
        assert_eq!(entries[0].publisher, registry.publisher);
        assert_eq!(
            entries[0].install_location.as_deref(),
            Some(r"C:\Program Files\Fixture")
        );
        assert_eq!(entries[0].registry_key, registry.registry_key);
        assert_eq!(entries[0].size_bytes, Some(1024));
    }

    #[test]
    fn same_product_in_different_user_contexts_stays_separate() {
        let base = InstallEntry {
            stable_id: "one".into(),
            display_name: "Fixture".into(),
            version: Some("1.0".into()),
            publisher: None,
            install_location: None,
            uninstall_command: None,
            quiet_uninstall_command: None,
            registry_key: None,
            product_id: Some("{PRODUCT}".into()),
            owner_sid: Some("S-1-5-user-one".into()),
            registry_view: None,
            account_scope: AccountScope::CurrentUser,
            kind: InstallKind::Msi,
            size_bytes: None,
            system_component: false,
            hidden: false,
        };
        let mut other_user = base.clone();
        other_user.owner_sid = Some("S-1-5-user-two".into());
        let mut entries = vec![base, other_user];
        dedupe_entries(&mut entries);
        assert_eq!(entries.len(), 2);
    }

    #[test]
    fn dedupe_merges_identical_records() {
        let base = InstallEntry {
            stable_id: "1".into(),
            display_name: "Fixture".into(),
            version: Some("1.0".into()),
            publisher: None,
            install_location: None,
            uninstall_command: None,
            quiet_uninstall_command: None,
            registry_key: None,
            product_id: Some("{A}".into()),
            owner_sid: None,
            registry_view: Some(RegistryView::X64),
            account_scope: AccountScope::Machine,
            kind: InstallKind::Msi,
            size_bytes: None,
            system_component: false,
            hidden: false,
        };
        let mut entries = vec![base.clone(), base];
        dedupe_entries(&mut entries);
        assert_eq!(entries.len(), 1);
    }

    #[test]
    fn same_view_distinct_uninstall_keys_stay_separate_even_when_names_match() {
        let base = InstallEntry {
            stable_id: "one".into(),
            display_name: "Same Name".into(),
            version: None,
            publisher: None,
            install_location: None,
            uninstall_command: Some(r"C:\fixture\uninstall.exe".into()),
            quiet_uninstall_command: None,
            registry_key: Some(
                r"HKCU\Software\Microsoft\Windows\CurrentVersion\Uninstall\AppOne".into(),
            ),
            product_id: None,
            owner_sid: Some("S-1-5-user".into()),
            registry_view: Some(RegistryView::X64),
            account_scope: AccountScope::CurrentUser,
            kind: InstallKind::Exe,
            size_bytes: None,
            system_component: false,
            hidden: false,
        };
        let mut sibling = base.clone();
        sibling.stable_id = "two".into();
        sibling.registry_key =
            Some(r"HKCU\Software\Microsoft\Windows\CurrentVersion\Uninstall\AppTwo".into());
        let mut entries = vec![base.clone(), sibling];
        dedupe_entries(&mut entries);
        assert_eq!(
            entries.len(),
            2,
            "distinct same-view uninstall keys must never merge"
        );

        let mut cross_view = base.clone();
        cross_view.stable_id = "x86-view".into();
        cross_view.registry_view = Some(RegistryView::X86);
        let mut entries = vec![base, cross_view];
        dedupe_entries(&mut entries);
        assert_eq!(
            entries.len(),
            1,
            "the same registration across registry views still merges"
        );
    }

    #[test]
    fn shell_integration_validation_rejects_non_wcleaner_and_relative_paths() {
        let relative = std::path::Path::new("wcleaner-cli.exe");
        assert!(validate_shell_integration_exe(relative).is_err());
        let not_cli = std::path::Path::new(
            r"C:\Windows
otepad.exe",
        );
        assert!(validate_shell_integration_exe(not_cli).is_err());
        let missing = std::path::Path::new(r"C:\definitely-missing\wcleaner-cli.exe");
        assert!(validate_shell_integration_exe(missing).is_err());
    }

    #[test]
    fn shell_verb_command_line_quotes_exe_and_target() {
        let exe = std::path::Path::new(r"C:\Tools\wcleaner-cli.exe");
        let command = shell_verb_command_line(exe);
        assert!(command.contains("wcleaner-cli.exe"));
        assert!(command.contains("uninstall forced-scan --path"));
        assert!(command.contains("%1"));
    }

    #[test]
    fn shell_monitor_command_line_quotes_exe_and_target() {
        let exe = std::path::Path::new(r"C:\Tools\wcleaner-cli.exe");
        let command = shell_monitor_command_line(exe);
        assert!(command.contains("wcleaner-cli.exe"));
        assert!(command.contains("trace monitor-installer --installer"));
        assert!(command.contains("%1"));
    }

    #[test]
    fn process_elevation_query_returns_token_evidence() {
        assert!(current_process_is_elevated().is_some());
    }

    #[test]
    fn shell_verb_definitions_include_forced_scan_and_monitored_install() {
        let exe = std::path::Path::new(r"C:\Tools\wcleaner-cli.exe");
        let definitions = shell_verb_definitions(exe);
        assert_eq!(definitions.len(), 3);
        assert_eq!(
            definitions
                .iter()
                .map(|definition| definition.target_class)
                .collect::<Vec<_>>(),
            vec!["*", "Directory", "exefile"]
        );
        assert!(definitions.iter().any(|definition| {
            definition
                .command_line
                .contains("uninstall forced-scan --path")
        }));
        assert!(definitions.iter().any(|definition| {
            definition
                .command_line
                .contains("trace monitor-installer --installer")
        }));
    }

    #[test]
    fn disk_space_preflight_rejects_impossible_requirement_before_mutation() {
        let temp = tempfile::tempdir().unwrap();
        let nested = temp.path().join("future").join("backup");
        assert!(matches!(
            ensure_free_space(&nested, u64::MAX),
            Err(WindowsAdapterError::InsufficientDiskSpace { .. })
        ));
        assert!(!nested.exists());
    }

    #[test]
    fn disk_space_preflight_accepts_zero_requirement_on_existing_volume() {
        let temp = tempfile::tempdir().unwrap();
        let space = ensure_free_space(temp.path(), 0).unwrap();
        assert!(space.total_bytes > 0);
    }

    #[test]
    fn registry_roots_keep_owned_key_separate_from_shared_startup_values() {
        let entry = InstallEntry {
            stable_id: "fixture".into(),
            display_name: "Alpha".into(),
            version: None,
            publisher: Some("Publisher".into()),
            install_location: None,
            uninstall_command: None,
            quiet_uninstall_command: None,
            registry_key: Some(r"HKCU\Software\Vendor\Alpha".into()),
            product_id: Some("{PRODUCT}".into()),
            owner_sid: None,
            registry_view: Some(RegistryView::X64),
            account_scope: AccountScope::CurrentUser,
            kind: InstallKind::Exe,
            size_bytes: None,
            system_component: false,
            hidden: false,
        };
        let roots = registry_scan_roots_for_install(&entry);
        let owned = roots
            .iter()
            .find(|root| root.key_path.ends_with(r"Vendor\Alpha"))
            .unwrap();
        assert!(!owned.shared_key);
        assert!(
            roots
                .iter()
                .filter(|root| root.shared_key)
                .all(|root| root.key_path.starts_with("HKCU"))
        );
        assert!(
            roots
                .iter()
                .filter(|root| root.shared_key)
                .all(|root| root.match_terms.contains(&"{PRODUCT}".to_string()))
        );
    }

    #[test]
    fn machine_registry_scan_roots_cover_both_registry_views() {
        let entry = InstallEntry {
            stable_id: "fixture".into(),
            display_name: "Alpha".into(),
            version: None,
            publisher: Some("Publisher".into()),
            install_location: None,
            uninstall_command: None,
            quiet_uninstall_command: None,
            registry_key: Some(r"HKLM\Software\Vendor\Alpha".into()),
            product_id: None,
            owner_sid: None,
            registry_view: Some(RegistryView::X64),
            account_scope: AccountScope::Machine,
            kind: InstallKind::Exe,
            size_bytes: None,
            system_component: false,
            hidden: false,
        };
        let roots = registry_scan_roots_for_install(&entry);
        let owned_views = roots
            .iter()
            .filter(|root| root.key_path == r"HKLM\Software\Vendor\Alpha")
            .map(|root| root.view.clone())
            .collect::<Vec<_>>();
        assert_eq!(owned_views.len(), 2);
        assert!(owned_views.contains(&RegistryView::X64));
        assert!(owned_views.contains(&RegistryView::X86));
        assert!(
            roots
                .iter()
                .filter(|root| root.shared_key && root.key_path.starts_with("HKLM"))
                .count()
                >= 4
        );
    }

    #[test]
    fn program_details_metadata_reports_location_state_without_registry() {
        let temp = tempfile::tempdir().unwrap();
        let entry = InstallEntry {
            stable_id: "fixture".into(),
            display_name: "Fixture".into(),
            version: None,
            publisher: None,
            install_location: Some(temp.path().display().to_string()),
            uninstall_command: None,
            quiet_uninstall_command: None,
            registry_key: None,
            product_id: None,
            owner_sid: None,
            registry_view: None,
            account_scope: AccountScope::CurrentUser,
            kind: InstallKind::Exe,
            size_bytes: None,
            system_component: false,
            hidden: false,
        };
        let metadata = program_details_metadata(&entry);
        assert_eq!(metadata.install_location_exists, Some(true));
        assert_eq!(metadata.install_location_is_reparse_point, Some(false));
        assert!(!metadata.registry_key_exists);
        assert!(metadata.registry_read_error.is_none());
    }

    #[test]
    fn critical_system_process_names_are_protected() {
        assert!(process_is_critical_system(
            r"C:\Windows\System32\svchost.exe"
        ));
        assert!(process_is_critical_system(r"C:\Windows\System32\lsass.exe"));
        assert!(!process_is_critical_system(r"C:\Windows\explorer.exe"));
        assert!(!process_is_critical_system(r"C:\Tools\notepad.exe"));
    }

    #[cfg(windows)]
    fn spawn_synthetic_sleep_process() -> std::process::Child {
        std::process::Command::new(r"C:\Windows\System32\WindowsPowerShell\v1.0\powershell.exe")
            .args([
                "-NoProfile",
                "-NonInteractive",
                "-Command",
                "Start-Sleep -Seconds 30",
            ])
            .spawn()
            .unwrap()
    }

    #[cfg(windows)]
    fn wait_for_process_identity(process_id: u32) -> ProcessIdentity {
        for _ in 0..50 {
            if let Some(identity) = process_identity(process_id) {
                return identity;
            }
            std::thread::sleep(std::time::Duration::from_millis(20));
        }
        panic!("synthetic process identity unavailable");
    }

    #[test]
    fn process_termination_rejects_critical_process_before_opening_target() {
        let result = terminate_process_if_identity_matches(
            4000000000,
            r"C:\Windows\System32\svchost.exe",
            1,
        );
        assert_eq!(
            result.unwrap_err(),
            "critical Windows process termination is protected"
        );
    }

    #[cfg(windows)]
    #[test]
    fn process_termination_rejects_changed_identity_without_mutating_process() {
        let mut child = spawn_synthetic_sleep_process();
        let identity = wait_for_process_identity(child.id());
        let result = terminate_process_if_identity_matches(
            child.id(),
            r"C:\Fixture\NotTheApprovedProcess.exe",
            identity.creation_filetime,
        );
        assert!(
            result
                .unwrap_err()
                .contains("identity changed since approval")
        );
        assert!(process_identity(child.id()).is_some());
        let _ = child.kill();
        let _ = child.wait();
    }

    #[cfg(windows)]
    #[test]
    fn process_termination_classifies_already_exited_process_before_identity_lookup() {
        let mut child = spawn_synthetic_sleep_process();
        let identity = wait_for_process_identity(child.id());
        child.kill().unwrap();
        child.wait().unwrap();
        let result = terminate_process_if_identity_matches(
            child.id(),
            &identity.executable_path,
            identity.creation_filetime,
        );
        assert_eq!(result, Ok(ProcessTerminationStatus::AlreadyExited));
    }

    #[cfg(windows)]
    #[test]
    #[ignore = "terminates a synthetic child process; run explicitly"]
    fn process_termination_exact_identity_terminates_synthetic_process() {
        let mut child = spawn_synthetic_sleep_process();
        let identity = wait_for_process_identity(child.id());
        let result = terminate_process_if_identity_matches(
            child.id(),
            &identity.executable_path,
            identity.creation_filetime,
        );
        assert_eq!(result, Ok(ProcessTerminationStatus::Terminated));
        let exited = child.wait().unwrap();
        assert!(exited.code().is_some());
    }

    #[test]
    fn process_details_json_preserves_optional_identity_fields() {
        let details = parse_process_details_json(serde_json::json!({
            "ProcessId": 42,
            "Name": "fixture.exe",
            "ExecutablePath": r"C:\Fixture\fixture.exe",
            "CommandLine": r"C:\Fixture\fixture.exe /quiet",
            "ParentProcessId": 7,
            "WorkingSetBytes": 4096,
            "CreatedUtc": "2026-01-02T03:04:05.0000000Z",
            "User": r"EXAMPLE\user"
        }))
        .unwrap();
        assert_eq!(details.process_id, 42);
        assert_eq!(details.parent_process_id, Some(7));
        assert_eq!(details.working_set_bytes, Some(4096));
        assert_eq!(details.user.as_deref(), Some(r"EXAMPLE\user"));
        assert!(parse_process_details_json(serde_json::Value::Null).is_none());
    }

    #[test]
    fn shortcut_search_locations_cover_start_menu_and_desktop() {
        let profile = std::path::Path::new(r"C:\Users\Alice");
        let user_locations = user_profile_shortcut_locations(profile);
        assert!(
            user_locations
                .iter()
                .any(|path| path.ends_with(std::path::Path::new(
                    r"AppData\Roaming\Microsoft\Windows\Start Menu\Programs"
                )))
        );
        assert!(
            user_locations
                .iter()
                .any(|path| path == &profile.join("Desktop"))
        );
        assert_eq!(
            program_data_shortcut_locations(std::path::Path::new(r"C:\ProgramData"))[0],
            std::path::Path::new(r"C:\ProgramData\Microsoft\Windows\Start Menu\Programs")
        );
    }

    #[test]
    fn users_profile_name_rejects_shared_service_and_nonprofile_roots() {
        assert_eq!(
            users_profile_name(std::path::Path::new(r"C:\Users\Alice")).as_deref(),
            Some("alice")
        );
        assert_eq!(
            users_profile_name(std::path::Path::new(r"C:\Users\Public")),
            None
        );
        assert_eq!(
            users_profile_name(std::path::Path::new(
                r"C:\Windows\System32\config\systemprofile"
            )),
            None
        );
        assert_eq!(
            users_profile_name(std::path::Path::new(r"\server\users\alice")),
            None
        );
    }

    #[test]
    fn profile_image_path_expansion_is_ascii_case_insensitive() {
        let system_root = std::env::var_os("SystemRoot")
            .map(|value| value.to_string_lossy().replace('/', "\\"))
            .unwrap_or_else(|| r"C:\Windows".into());
        assert_eq!(
            expand_profile_image_path(r"%SYSTEMROOT%\system32"),
            format!(r"{system_root}\system32")
        );
        assert_eq!(
            expand_profile_image_path(r"%systemroot%\system32"),
            format!(r"{system_root}\system32")
        );
    }

    #[test]
    fn file_scan_locations_report_files_missing_paths_and_symlinks() {
        let temp = tempfile::tempdir().unwrap();
        let file = temp.path().join("not-a-directory");
        std::fs::write(&file, b"fixture").unwrap();
        let directory = temp.path().join("directory");
        std::fs::create_dir_all(directory.join("Alpha")).unwrap();
        let entry = InstallEntry {
            stable_id: "fixture".into(),
            display_name: "Alpha".into(),
            version: None,
            publisher: None,
            install_location: None,
            uninstall_command: None,
            quiet_uninstall_command: None,
            registry_key: None,
            product_id: None,
            owner_sid: None,
            registry_view: None,
            account_scope: AccountScope::CurrentUser,
            kind: InstallKind::Exe,
            size_bytes: None,
            system_component: false,
            hidden: false,
        };
        let missing = temp.path().join("missing");
        let derivation =
            file_scan_roots_for_install_in_locations(&entry, &[file.clone(), missing.clone()]);
        assert!(derivation.roots.is_empty());
        assert_eq!(derivation.skipped_locations.len(), 2);
        assert!(
            derivation
                .skipped_locations
                .iter()
                .any(|detail| detail.contains("not a plain directory"))
        );
        assert!(
            derivation
                .skipped_locations
                .iter()
                .any(|detail| detail.contains("unavailable"))
        );
        #[cfg(windows)]
        {
            let link = temp.path().join("linked-directory");
            if std::os::windows::fs::symlink_dir(&directory, &link).is_ok() {
                let derivation = file_scan_roots_for_install_in_locations(&entry, &[link]);
                assert!(derivation.roots.is_empty());
                assert_eq!(derivation.skipped_locations.len(), 1);
                assert!(derivation.skipped_locations[0].contains("redirected link"));
            }
        }
    }

    #[test]
    fn file_scan_roots_use_exact_profile_names_not_similar_names() {
        let temp = tempfile::tempdir().unwrap();
        std::fs::create_dir(temp.path().join("Alpha")).unwrap();
        std::fs::create_dir(temp.path().join("Publisher Alpha")).unwrap();
        std::fs::create_dir(temp.path().join("AlphaTools")).unwrap();
        std::fs::create_dir(temp.path().join("Alpha!")).unwrap();
        let entry = InstallEntry {
            stable_id: "fixture".into(),
            display_name: "Alpha".into(),
            version: None,
            publisher: Some("Publisher".into()),
            install_location: Some(r"C:\Program Files\Alpha".into()),
            uninstall_command: None,
            quiet_uninstall_command: None,
            registry_key: None,
            product_id: None,
            owner_sid: None,
            registry_view: None,
            account_scope: AccountScope::CurrentUser,
            kind: InstallKind::Exe,
            size_bytes: None,
            system_component: false,
            hidden: false,
        };
        let roots =
            file_scan_roots_for_install_in_locations(&entry, &[temp.path().to_path_buf()]).roots;
        assert_eq!(roots.len(), 3);
        assert!(roots.iter().any(|root| root.path.ends_with("Alpha")));
        assert!(
            roots
                .iter()
                .any(|root| root.path.ends_with("Publisher Alpha"))
        );
        assert!(!roots.iter().any(|root| root.path.ends_with("AlphaTools")));
        assert!(!roots.iter().any(|root| root.path.ends_with("Alpha!")));
    }
}

fn sha256_hex(bytes: &[u8]) -> String {
    let mut hasher = sha2::Sha256::default();
    sha2::Digest::update(&mut hasher, bytes);
    sha2::Digest::finalize(hasher)
        .iter()
        .map(|byte| format!("{byte:02x}"))
        .collect()
}

pub struct WindowsRegistryBackupIo {
    pub max_depth: usize,
    pub max_entries: usize,
}

impl Default for WindowsRegistryBackupIo {
    fn default() -> Self {
        Self {
            max_depth: 64,
            max_entries: 100_000,
        }
    }
}

impl wcleaner_backup::registry::RegistryBackupIo for WindowsRegistryBackupIo {
    fn machine_fingerprint(&self) -> String {
        let machine_guid = LOCAL_MACHINE
            .open(r"SOFTWARE\Microsoft\Cryptography")
            .and_then(|key| key.get_string("MachineGuid"))
            .unwrap_or_else(|_| "machine-guid-unavailable".into());
        let computer_name = std::env::var("COMPUTERNAME").unwrap_or_else(|_| "unknown-host".into());
        sha256_hex(format!("{machine_guid}|{computer_name}").as_bytes())
    }

    fn account_identity(&self) -> Option<String> {
        Some(windows_account_identity())
    }

    fn key_exists(&self, view: &RegistryView, key_path: &str) -> Result<bool, String> {
        match open_registry_path_raw(view, key_path, false) {
            Ok(_) => Ok(true),
            Err(error) if registry_error_is_not_found(&error) => Ok(false),
            Err(error) => Err(error.to_string()),
        }
    }

    fn snapshot_key(
        &self,
        view: &RegistryView,
        key_path: &str,
    ) -> Result<wcleaner_backup::registry::RegistryKeySnapshot, String> {
        let key = open_registry_path(view, key_path)?;
        let mut entries = 0usize;
        snapshot_registry_key_recursive(
            &key,
            key_path,
            view,
            0,
            &mut entries,
            self.max_depth,
            self.max_entries,
        )
    }

    fn restore_key(
        &mut self,
        snapshot: &wcleaner_backup::registry::RegistryKeySnapshot,
    ) -> Result<(), String> {
        let transaction =
            windows_registry::Transaction::new().map_err(|error| error.to_string())?;
        let (root, relative) = registry_root_parts(&snapshot.key_path)?;
        let access = registry_view_access(&snapshot.view);
        let mut existing = Vec::new();
        if let Ok(key) = open_registry_path(&snapshot.view, &snapshot.key_path) {
            collect_registry_paths(&key, &relative, &mut existing)?;
        }
        existing.sort_by_key(|path| std::cmp::Reverse(path.matches('\\').count()));
        for path in existing {
            delete_registry_key_transacted(root, &path, access, &transaction)?;
        }
        let key = create_registry_key_transacted(root, &relative, access, &transaction)?;
        write_registry_snapshot(&key, snapshot, access, &transaction)?;
        transaction.commit().map_err(|error| error.to_string())?;
        apply_registry_snapshot_security(snapshot)?;
        Ok(())
    }

    fn restore_selected_values(
        &mut self,
        snapshot: &wcleaner_backup::registry::RegistryKeySnapshot,
        value_names: &[String],
    ) -> Result<(), String> {
        let transaction =
            windows_registry::Transaction::new().map_err(|error| error.to_string())?;
        let (root, relative) = registry_root_parts(&snapshot.key_path)?;
        let access = registry_view_access(&snapshot.view);
        let key = create_registry_key_transacted(root, &relative, access, &transaction)?;
        for value_name in value_names {
            if let Some(value) = snapshot
                .values
                .iter()
                .find(|value| value.name.eq_ignore_ascii_case(value_name))
            {
                write_registry_value(&key, value)?;
            } else if let Err(error) = key.remove_value(value_name)
                && !registry_error_is_not_found(&error)
            {
                return Err(error.to_string());
            }
        }
        transaction.commit().map_err(|error| error.to_string())
    }
}

#[derive(Debug, thiserror::Error)]
pub enum RegistryDeleteError {
    #[error("registry delete path is unsafe: {0}")]
    UnsafePath(String),
    #[error("registry delete failed: {0}")]
    Delete(String),
}

/// Current OS build number for update-manifest minimum-os evaluation.
/// Uses ntdll RtlGetVersion because GetVersionExW reports compatibility
/// version lies (build 9200) for unmanifested processes on modern Windows.
/// Failure returns None rather than guessing.
/// Authenticode verification result for a single file, obtained through the
/// platform Authenticode runtime (PowerShell Get-AuthenticodeSignature is the
/// supported narrow adapter: it uses WinVerifyTrust with the system trust
/// policy, so behavior matches Windows Explorer signature validation).
#[derive(Clone, Debug, Eq, PartialEq)]
pub struct AuthenticodeSignature {
    /// True only when the platform reports the signature as Valid: correctly
    /// signed, chain trusted, not revoked, not tampered.
    pub valid: bool,
    /// Raw platform status string (Valid, NotSigned, HashMismatch, ...).
    pub status: String,
    /// SHA1 thumbprint of the leaf signer certificate, uppercase hex, when a
    /// signer certificate exists regardless of trust status.
    pub signer_thumbprint: Option<String>,
}

/// Verify the Authenticode signature of a PE/MSI file using the platform
/// trust runtime. Returns Err only when verification infrastructure itself
/// is unavailable; an unsigned or tampered file is a successful result with
/// valid=false, never an error, so callers can make their own policy choice.
pub fn schedule_boot_file_replace(
    source: &std::path::Path,
    target: &std::path::Path,
) -> Result<(), String> {
    use windows::Win32::Storage::FileSystem::{
        MOVEFILE_DELAY_UNTIL_REBOOT, MOVEFILE_REPLACE_EXISTING, MoveFileExW,
    };
    use windows::core::HSTRING;
    // MOVEFILE_DELAY_UNTIL_REBOOT moves files at boot before any process can
    // lock them, which is the canonical mechanism for replacing a running
    // executable image. The source must persist until the boot completes; the
    // rollback snapshot in %PROGRAMDATA% satisfies that because restore is
    // not complete until the replacement happens.
    unsafe {
        MoveFileExW(
            &HSTRING::from(source.as_os_str()),
            &HSTRING::from(target.as_os_str()),
            MOVEFILE_DELAY_UNTIL_REBOOT | MOVEFILE_REPLACE_EXISTING,
        )
    }
    .map_err(|error| format!("MoveFileExW delayed replacement failed: {error}"))
}

pub fn schedule_boot_file_delete(target: &std::path::Path) -> Result<(), String> {
    use windows::Win32::Storage::FileSystem::{MOVEFILE_DELAY_UNTIL_REBOOT, MoveFileExW};
    use windows::core::HSTRING;
    // A null destination schedules deletion at boot before any process can
    // lock the file again.
    unsafe {
        MoveFileExW(
            &HSTRING::from(target.as_os_str()),
            None,
            MOVEFILE_DELAY_UNTIL_REBOOT,
        )
    }
    .map_err(|error| format!("MoveFileExW delayed deletion failed: {error}"))
}

/// Capture the raw self-relative security descriptor bytes of a file.
/// Byte-exact fidelity: no SDDL conversion, no parsing. None means capture
/// failed and callers must treat ACL fidelity as unavailable, never fabricated.
pub fn security_descriptor_bytes(path: &std::path::Path) -> Option<Vec<u8>> {
    use std::os::windows::ffi::OsStrExt as _;
    use windows::Win32::Security::{
        DACL_SECURITY_INFORMATION, GROUP_SECURITY_INFORMATION, GetFileSecurityW,
        OWNER_SECURITY_INFORMATION,
    };
    use windows::core::PCWSTR;
    let wide: Vec<u16> = path
        .as_os_str()
        .encode_wide()
        .chain(std::iter::once(0))
        .collect();
    let info =
        OWNER_SECURITY_INFORMATION.0 | GROUP_SECURITY_INFORMATION.0 | DACL_SECURITY_INFORMATION.0;
    let mut needed = 0u32;
    let _ = unsafe { GetFileSecurityW(PCWSTR(wide.as_ptr()), info, None, 0, &mut needed) };
    if needed == 0 || needed > 1024 * 1024 {
        return None;
    }
    let mut buffer = vec![0u8; needed as usize];
    let mut written = 0u32;
    let ok = unsafe {
        GetFileSecurityW(
            PCWSTR(wide.as_ptr()),
            info,
            Some(windows::Win32::Security::PSECURITY_DESCRIPTOR(
                buffer.as_mut_ptr() as *mut _,
            )),
            needed,
            &mut written,
        )
    };
    if ok.as_bool() { Some(buffer) } else { None }
}

/// Apply raw self-relative security descriptor bytes exactly. Fails closed.
pub fn apply_security_descriptor_bytes(
    path: &std::path::Path,
    descriptor: &[u8],
) -> Result<(), String> {
    use std::os::windows::ffi::OsStrExt as _;
    use windows::Win32::Security::{
        DACL_SECURITY_INFORMATION, GROUP_SECURITY_INFORMATION, OBJECT_SECURITY_INFORMATION,
        OWNER_SECURITY_INFORMATION, SetFileSecurityW,
    };
    use windows::core::PCWSTR;
    if descriptor.is_empty() || descriptor.len() > 1024 * 1024 {
        return Err("security descriptor size invalid".to_string());
    }
    let wide: Vec<u16> = path
        .as_os_str()
        .encode_wide()
        .chain(std::iter::once(0))
        .collect();
    let info = OBJECT_SECURITY_INFORMATION(
        OWNER_SECURITY_INFORMATION.0 | GROUP_SECURITY_INFORMATION.0 | DACL_SECURITY_INFORMATION.0,
    );
    let mut owned = descriptor.to_vec();
    let ok = unsafe {
        SetFileSecurityW(
            PCWSTR(wide.as_ptr()),
            info,
            windows::Win32::Security::PSECURITY_DESCRIPTOR(owned.as_mut_ptr() as *mut _),
        )
    };
    if ok.as_bool() {
        Ok(())
    } else {
        Err(format!(
            "SetFileSecurityW failed: {}",
            std::io::Error::last_os_error()
        ))
    }
}

/// Apply Win32 file attributes exactly as captured. Fails closed.
pub fn set_file_attributes(path: &std::path::Path, attributes: u32) -> Result<(), String> {
    use std::os::windows::ffi::OsStrExt as _;
    use windows::Win32::Storage::FileSystem::SetFileAttributesW;
    use windows::core::PCWSTR;
    let wide: Vec<u16> = path
        .as_os_str()
        .encode_wide()
        .chain(std::iter::once(0))
        .collect();
    unsafe {
        SetFileAttributesW(
            PCWSTR(wide.as_ptr()),
            windows::Win32::Storage::FileSystem::FILE_FLAGS_AND_ATTRIBUTES(attributes),
        )
    }
    .map_err(|error| format!("SetFileAttributesW failed: {error}"))
}

/// Read Win32 file attributes without following links.
pub fn file_attributes_of(path: &std::path::Path) -> u32 {
    use std::os::windows::fs::MetadataExt as _;
    std::fs::symlink_metadata(path)
        .map(|meta| meta.file_attributes())
        .unwrap_or(0)
}

pub fn reparse_point_target(path: &std::path::Path) -> Result<(bool, String), String> {
    use std::os::windows::ffi::OsStrExt as _;
    use windows::Win32::Foundation::{CloseHandle, INVALID_HANDLE_VALUE};
    use windows::Win32::Storage::FileSystem::{
        CreateFileW, FILE_FLAG_BACKUP_SEMANTICS, FILE_FLAG_OPEN_REPARSE_POINT, FILE_SHARE_DELETE,
        FILE_SHARE_READ, FILE_SHARE_WRITE, OPEN_EXISTING,
    };
    use windows::Win32::System::IO::DeviceIoControl;
    use windows::Win32::System::Ioctl::FSCTL_GET_REPARSE_POINT;
    use windows::core::PCWSTR;

    const IO_REPARSE_TAG_MOUNT_POINT: u32 = 0xA000_0003;
    const IO_REPARSE_TAG_SYMLINK: u32 = 0xA000_000C;

    fn utf16_field(buffer: &[u8], base: usize, offset: u16, length: u16) -> String {
        let start = base + offset as usize;
        let end = start.saturating_add(length as usize).min(buffer.len());
        if start >= end {
            return String::new();
        }
        let mut units = Vec::with_capacity((end - start) / 2);
        let mut index = start;
        while index + 1 < end {
            units.push(u16::from_le_bytes([buffer[index], buffer[index + 1]]));
            index += 2;
        }
        String::from_utf16_lossy(&units)
    }

    let path_text = path.display().to_string();
    if path_text.len() > 1024 || path_text.contains('\n') || path_text.contains('\r') {
        return Err("reparse path rejected".to_string());
    }
    let wide: Vec<u16> = path
        .as_os_str()
        .encode_wide()
        .chain(std::iter::once(0))
        .collect();
    let handle = unsafe {
        CreateFileW(
            PCWSTR(wide.as_ptr()),
            0x4000_0000,
            FILE_SHARE_READ | FILE_SHARE_WRITE | FILE_SHARE_DELETE,
            None,
            OPEN_EXISTING,
            FILE_FLAG_BACKUP_SEMANTICS | FILE_FLAG_OPEN_REPARSE_POINT,
            None,
        )
    }
    .map_err(|error| format!("reparse query open failed: {error}"))?;
    if handle == INVALID_HANDLE_VALUE {
        return Err(format!(
            "reparse query open failed: {}",
            std::io::Error::last_os_error()
        ));
    }
    let mut buffer = vec![0u8; 16 * 1024];
    let mut returned = 0u32;
    let result = unsafe {
        DeviceIoControl(
            handle,
            FSCTL_GET_REPARSE_POINT,
            None,
            0,
            Some(buffer.as_mut_ptr() as *mut _),
            buffer.len() as u32,
            Some(&mut returned),
            None,
        )
    };
    // SAFETY: handle was opened above and is closed exactly once here.
    unsafe {
        let _ = CloseHandle(handle);
    }
    result.map_err(|error| format!("FSCTL_GET_REPARSE_POINT failed: {error}"))?;
    let available = (returned as usize).min(buffer.len());
    if available < 8 {
        return Err("not a reparse point: truncated buffer".into());
    }
    let tag = u32::from_le_bytes([buffer[0], buffer[1], buffer[2], buffer[3]]);
    let (is_junction, base) = match tag {
        IO_REPARSE_TAG_MOUNT_POINT => (true, 16usize),
        IO_REPARSE_TAG_SYMLINK => (false, 20usize),
        _ => return Err(format!("not a reparse point: tag {tag:#x}")),
    };
    if available < base {
        return Err("not a reparse point: truncated buffer".into());
    }
    let substitute_offset = u16::from_le_bytes([buffer[8], buffer[9]]);
    let substitute_length = u16::from_le_bytes([buffer[10], buffer[11]]);
    let print_offset = u16::from_le_bytes([buffer[12], buffer[13]]);
    let print_length = u16::from_le_bytes([buffer[14], buffer[15]]);
    let print_name = utf16_field(&buffer[..available], base, print_offset, print_length);
    let substitute_name = utf16_field(
        &buffer[..available],
        base,
        substitute_offset,
        substitute_length,
    );
    let target = if print_name.is_empty() {
        substitute_name
            .strip_prefix("\\??\\")
            .unwrap_or(&substitute_name)
            .to_string()
    } else {
        print_name
    };
    Ok((is_junction, target))
}

pub fn create_junction(link: &std::path::Path, target: &str) -> Result<(), String> {
    create_reparse_link(link, target, true, true)
}

/// Create a junction or symlink exactly. Symlinks go through CreateSymbolicLinkW
/// directly - no shell, no command line, so every legal path character round-
/// trips exactly. Junctions use the PowerShell New-Item surface with single-
/// quote doubling, which is exact for all legal path characters.
pub fn create_reparse_link(
    link: &std::path::Path,
    target: &str,
    junction: bool,
    target_is_dir: bool,
) -> Result<(), String> {
    if junction && !target_is_dir {
        return Err("junctions are always directory links".to_string());
    }
    if junction {
        return create_junction_inner(link, target);
    }
    use std::os::windows::ffi::OsStrExt as _;
    use windows::Win32::Storage::FileSystem::{
        CreateSymbolicLinkW, SYMBOLIC_LINK_FLAG_DIRECTORY, SYMBOLIC_LINK_FLAGS,
    };
    use windows::core::PCWSTR;
    let link_wide: Vec<u16> = link
        .as_os_str()
        .encode_wide()
        .chain(std::iter::once(0))
        .collect();
    let target_wide: Vec<u16> = std::ffi::OsStr::new(target)
        .encode_wide()
        .chain(std::iter::once(0))
        .collect();
    let flags = if target_is_dir {
        SYMBOLIC_LINK_FLAG_DIRECTORY
    } else {
        SYMBOLIC_LINK_FLAGS(0)
    };
    let ok = unsafe {
        CreateSymbolicLinkW(
            PCWSTR(link_wide.as_ptr()),
            PCWSTR(target_wide.as_ptr()),
            flags,
        )
    };
    if ok {
        Ok(())
    } else {
        Err(format!(
            "CreateSymbolicLinkW failed: {}",
            std::io::Error::last_os_error()
        ))
    }
}

/// Junction creation through FSCTL_SET_REPARSE_POINT directly. This is the
/// only exact surface: PowerShell New-Item refuses nonexistent targets and
/// cmd mklink mangles cmd-metacharacter paths through command-line parsing.
fn create_junction_inner(link: &std::path::Path, target: &str) -> Result<(), String> {
    use std::os::windows::ffi::OsStrExt as _;
    use windows::Win32::Foundation::{CloseHandle, INVALID_HANDLE_VALUE};
    use windows::Win32::Storage::FileSystem::{
        CreateDirectoryW, CreateFileW, FILE_FLAG_BACKUP_SEMANTICS, FILE_FLAG_OPEN_REPARSE_POINT,
        FILE_SHARE_READ, FILE_SHARE_WRITE, OPEN_EXISTING,
    };
    use windows::Win32::System::IO::DeviceIoControl;
    use windows::Win32::System::Ioctl::FSCTL_SET_REPARSE_POINT;
    use windows::core::PCWSTR;

    if target.len() > 1024 {
        return Err("junction target too long".to_string());
    }
    let wide_link: Vec<u16> = link
        .as_os_str()
        .encode_wide()
        .chain(std::iter::once(0))
        .collect();
    // The link directory must exist empty before the reparse point is set.
    // The directory may already exist when recreating over a cleaned link;
    // only a creation failure other than already-exists is fatal, and the
    // subsequent reparse ioctl fails closed in that case anyway.
    let _ = unsafe { CreateDirectoryW(PCWSTR(wide_link.as_ptr()), None) };

    // Substitute name uses the \??\ prefix; print name is the display form.
    let substitute = format!("\\??\\{target}");
    let sub_wide: Vec<u16> = substitute.encode_utf16().collect();
    let print_wide: Vec<u16> = target.encode_utf16().collect();

    // REPARSE_DATA_BUFFER for IO_REPARSE_TAG_MOUNT_POINT:
    // tag u32, datalen u16, reserved u16, then substitute/print offsets+lengths
    // relative to the path buffer start, then the UTF-16 path data.
    let sub_bytes = (sub_wide.len() * 2) as u16;
    let print_bytes = (print_wide.len() * 2) as u16;
    let header = 8u16; // tag + datalen + reserved
    let mount_header = 8u16; // 4 x u16 offset/length fields
    let data_len = mount_header + sub_bytes + 2 + print_bytes + 2;
    let total = (header + data_len) as usize;
    let mut buffer = vec![0u8; total];
    let tag = 0xA0000003u32; // IO_REPARSE_TAG_MOUNT_POINT
    buffer[0..4].copy_from_slice(&tag.to_le_bytes());
    buffer[4..6].copy_from_slice(&data_len.to_le_bytes());
    // substitute name first, print name after it
    buffer[8..10].copy_from_slice(&0u16.to_le_bytes()); // SubstituteNameOffset
    buffer[10..12].copy_from_slice(&sub_bytes.to_le_bytes()); // SubstituteNameLength
    buffer[12..14].copy_from_slice(&(sub_bytes + 2).to_le_bytes()); // PrintNameOffset
    buffer[14..16].copy_from_slice(&print_bytes.to_le_bytes()); // PrintNameLength
    let path_start = (header + mount_header) as usize;
    for (index, unit) in sub_wide.iter().enumerate() {
        let at = path_start + index * 2;
        buffer[at..at + 2].copy_from_slice(&unit.to_le_bytes());
    }
    let print_start = path_start + sub_bytes as usize + 2;
    for (index, unit) in print_wide.iter().enumerate() {
        let at = print_start + index * 2;
        buffer[at..at + 2].copy_from_slice(&unit.to_le_bytes());
    }

    let handle = unsafe {
        CreateFileW(
            PCWSTR(wide_link.as_ptr()),
            0x40000000,
            FILE_SHARE_READ | FILE_SHARE_WRITE,
            None,
            OPEN_EXISTING,
            FILE_FLAG_BACKUP_SEMANTICS | FILE_FLAG_OPEN_REPARSE_POINT,
            None,
        )
    };
    let handle = match handle {
        Ok(h) if h != INVALID_HANDLE_VALUE => h,
        _ => {
            return Err(format!(
                "junction handle open failed: {}",
                std::io::Error::last_os_error()
            ));
        }
    };
    let mut returned = 0u32;
    let ok = unsafe {
        DeviceIoControl(
            handle,
            FSCTL_SET_REPARSE_POINT,
            Some(buffer.as_ptr() as *const _),
            buffer.len() as u32,
            None,
            0,
            Some(&mut returned),
            None,
        )
    };
    unsafe {
        let _ = CloseHandle(handle);
    };
    match ok {
        Ok(()) => Ok(()),
        Err(error) => Err(format!("FSCTL_SET_REPARSE_POINT failed: {error}")),
    }
}

fn win_verify_trust_call(
    data: &mut windows_sys::Win32::Security::WinTrust::WINTRUST_DATA,
    action: &mut windows_sys::core::GUID,
) -> i32 {
    use windows_sys::Win32::Security::WinTrust::{WINTRUST_DATA, WinVerifyTrust};
    // SAFETY: `data` and `action` are valid mutable pointers for the call; the
    // caller closes any state handle returned in `data.hWVTStateData`.
    unsafe {
        WinVerifyTrust(
            std::ptr::null_mut(),
            action,
            (data as *mut WINTRUST_DATA).cast(),
        )
    }
}

fn win_verify_trust_close(
    data: &mut windows_sys::Win32::Security::WinTrust::WINTRUST_DATA,
    action: &mut windows_sys::core::GUID,
) {
    use windows_sys::Win32::Security::WinTrust::WTD_STATEACTION_CLOSE;
    data.dwStateAction = WTD_STATEACTION_CLOSE;
    let _ = win_verify_trust_call(data, action);
}

/// Asks again about a signature that verified, this time with the revocation
/// lists that Windows already keeps on this computer. Nothing is downloaded,
/// so only a definite answer counts: a missing list proves nothing.
fn revoked_code(
    data: &windows_sys::Win32::Security::WinTrust::WINTRUST_DATA,
    action: &mut windows_sys::core::GUID,
) -> Option<i32> {
    use windows_sys::Win32::Security::WinTrust::{
        WTD_CACHE_ONLY_URL_RETRIEVAL, WTD_REVOCATION_CHECK_CHAIN_EXCLUDE_ROOT,
        WTD_REVOKE_WHOLECHAIN, WTD_STATEACTION_VERIFY,
    };
    let mut data = *data;
    data.fdwRevocationChecks = WTD_REVOKE_WHOLECHAIN;
    data.dwProvFlags = WTD_REVOCATION_CHECK_CHAIN_EXCLUDE_ROOT | WTD_CACHE_ONLY_URL_RETRIEVAL;
    data.dwStateAction = WTD_STATEACTION_VERIFY;
    data.hWVTStateData = std::ptr::null_mut();
    let code = win_verify_trust_call(&mut data, action);
    win_verify_trust_close(&mut data, action);
    (signature_status(code as u32) == "Revoked").then_some(code)
}

fn signature_status(code: u32) -> &'static str {
    match code {
        0 => "Valid",
        0x800B_0100 => "NotSigned",
        0x8009_6010 => "HashMismatch",
        0x800B_0111 => "Distrusted",
        // CRYPT_E_REVOKED and CERT_E_REVOKED.
        0x8009_2010 | 0x800B_010C => "Revoked",
        0x800B_0004 => "NotTrusted",
        _ => "Invalid",
    }
}

fn win_verify_trust_thumbprint(state: windows_sys::Win32::Foundation::HANDLE) -> Option<String> {
    use windows_sys::Win32::Security::Cryptography::{
        CERT_SHA1_HASH_PROP_ID, CertGetCertificateContextProperty,
    };
    use windows_sys::Win32::Security::WinTrust::{
        CRYPT_PROVIDER_CERT, CRYPT_PROVIDER_SGNR, WTHelperGetProvCertFromChain,
        WTHelperGetProvSignerFromChain, WTHelperProvDataFromStateData,
    };
    if state.is_null() {
        return None;
    }
    // SAFETY: the state data is owned by the active WinVerifyTrust state; the
    // returned provider/signer/certificate pointers are only read while that
    // state remains open, before STATEACTION_CLOSE.
    unsafe {
        let provider = WTHelperProvDataFromStateData(state);
        if provider.is_null() {
            return None;
        }
        let signer: *mut CRYPT_PROVIDER_SGNR = WTHelperGetProvSignerFromChain(provider, 0, 0, 0);
        if signer.is_null() {
            return None;
        }
        let signer_cert: *mut CRYPT_PROVIDER_CERT = WTHelperGetProvCertFromChain(signer, 0);
        if signer_cert.is_null() || (*signer_cert).pCert.is_null() {
            return None;
        }
        let mut hash = [0u8; 20];
        let mut hash_len = hash.len() as u32;
        if CertGetCertificateContextProperty(
            (*signer_cert).pCert,
            CERT_SHA1_HASH_PROP_ID,
            hash.as_mut_ptr().cast(),
            &mut hash_len,
        ) == 0
            || hash_len != hash.len() as u32
        {
            return None;
        }
        Some(hash.iter().map(|byte| format!("{byte:02X}")).collect())
    }
}

fn win_verify_catalog_signature(
    wide_path: &[u16],
    action: &mut windows_sys::core::GUID,
) -> Option<(i32, Option<String>)> {
    use windows_sys::Win32::Foundation::{CloseHandle, GENERIC_READ, HANDLE, INVALID_HANDLE_VALUE};
    use windows_sys::Win32::Security::Cryptography::Catalog::{
        CATALOG_INFO, CryptCATAdminAcquireContext2, CryptCATAdminCalcHashFromFileHandle2,
        CryptCATAdminEnumCatalogFromHash, CryptCATAdminReleaseCatalogContext,
        CryptCATAdminReleaseContext, CryptCATCatalogInfoFromContext,
    };
    use windows_sys::Win32::Security::WinTrust::{
        WINTRUST_CATALOG_INFO, WINTRUST_DATA, WINTRUST_DATA_0, WTD_CHOICE_CATALOG,
        WTD_REVOCATION_CHECK_NONE, WTD_REVOKE_NONE, WTD_STATEACTION_VERIFY, WTD_UI_NONE,
    };
    use windows_sys::Win32::Storage::FileSystem::{
        CreateFileW, FILE_ATTRIBUTE_NORMAL, FILE_SHARE_DELETE, FILE_SHARE_READ, FILE_SHARE_WRITE,
        OPEN_EXISTING,
    };

    // SAFETY: CreateFileW returns an owned handle or INVALID_HANDLE_VALUE; the
    // handle is closed before this function returns on every path.
    let file_handle = unsafe {
        CreateFileW(
            wide_path.as_ptr(),
            GENERIC_READ,
            FILE_SHARE_READ | FILE_SHARE_WRITE | FILE_SHARE_DELETE,
            std::ptr::null(),
            OPEN_EXISTING,
            FILE_ATTRIBUTE_NORMAL,
            std::ptr::null_mut(),
        )
    };
    if file_handle == INVALID_HANDLE_VALUE {
        return None;
    }
    let outcome = (|| -> Option<(i32, Option<String>)> {
        let sha256: Vec<u16> = "SHA256\0".encode_utf16().collect();
        let mut catalog_admin: isize = 0;
        // SAFETY: the output pointer and UTF-16 algorithm name are valid for
        // the call; a successful context is released below.
        if unsafe {
            CryptCATAdminAcquireContext2(
                &mut catalog_admin,
                std::ptr::null(),
                sha256.as_ptr(),
                std::ptr::null(),
                0,
            )
        } == 0
        {
            return None;
        }
        let mut outcome = None;
        let mut hash = [0u8; 64];
        let mut hash_len = hash.len() as u32;
        // SAFETY: `file_handle` is open, the hash buffer is valid, and
        // `catalog_admin` is a live context.
        let hash_ok = unsafe {
            CryptCATAdminCalcHashFromFileHandle2(
                catalog_admin,
                file_handle as HANDLE,
                &mut hash_len,
                hash.as_mut_ptr(),
                0,
            )
        } != 0;
        if hash_ok && hash_len as usize <= hash.len() {
            // SAFETY: the hash buffer contains `hash_len` bytes; the returned
            // catalog context is released below.
            let catalog_context = unsafe {
                CryptCATAdminEnumCatalogFromHash(
                    catalog_admin,
                    hash.as_ptr(),
                    hash_len,
                    0,
                    std::ptr::null_mut(),
                )
            };
            if catalog_context != 0 {
                let mut catalog_info = CATALOG_INFO {
                    cbStruct: std::mem::size_of::<CATALOG_INFO>() as u32,
                    ..Default::default()
                };
                // SAFETY: `catalog_context` is live and `catalog_info` is a
                // valid output buffer.
                if unsafe { CryptCATCatalogInfoFromContext(catalog_context, &mut catalog_info, 0) }
                    != 0
                {
                    let member_tag: String = hash[..hash_len as usize]
                        .iter()
                        .map(|byte| format!("{byte:02X}"))
                        .collect();
                    let member_tag_wide: Vec<u16> = member_tag
                        .encode_utf16()
                        .chain(std::iter::once(0))
                        .collect();
                    let mut catalog_info_data = WINTRUST_CATALOG_INFO {
                        cbStruct: std::mem::size_of::<WINTRUST_CATALOG_INFO>() as u32,
                        dwCatalogVersion: 0,
                        pcwszCatalogFilePath: catalog_info.wszCatalogFile.as_ptr(),
                        pcwszMemberTag: member_tag_wide.as_ptr(),
                        pcwszMemberFilePath: wide_path.as_ptr(),
                        hMemberFile: file_handle,
                        pbCalculatedFileHash: hash.as_mut_ptr(),
                        cbCalculatedFileHash: hash_len,
                        pcCatalogContext: std::ptr::null_mut(),
                        hCatAdmin: catalog_admin,
                    };
                    let mut trust_data = WINTRUST_DATA {
                        cbStruct: std::mem::size_of::<WINTRUST_DATA>() as u32,
                        dwUIChoice: WTD_UI_NONE,
                        fdwRevocationChecks: WTD_REVOKE_NONE,
                        dwUnionChoice: WTD_CHOICE_CATALOG,
                        Anonymous: WINTRUST_DATA_0 {
                            pCatalog: &mut catalog_info_data,
                        },
                        dwStateAction: WTD_STATEACTION_VERIFY,
                        dwProvFlags: WTD_REVOCATION_CHECK_NONE,
                        ..Default::default()
                    };
                    let mut code = win_verify_trust_call(&mut trust_data, action);
                    let thumbprint = win_verify_trust_thumbprint(trust_data.hWVTStateData);
                    win_verify_trust_close(&mut trust_data, action);
                    if code == 0 {
                        code = revoked_code(&trust_data, action).unwrap_or(code);
                    }
                    outcome = Some((code, thumbprint));
                }
                // SAFETY: `catalog_context` was returned by
                // CryptCATAdminEnumCatalogFromHash for this admin context.
                unsafe {
                    let _ = CryptCATAdminReleaseCatalogContext(catalog_admin, catalog_context, 0);
                }
            }
        }
        // SAFETY: `catalog_admin` was acquired above and is released once.
        unsafe {
            let _ = CryptCATAdminReleaseContext(catalog_admin, 0);
        }
        outcome
    })();
    // SAFETY: `file_handle` was opened above and is closed exactly once.
    unsafe {
        let _ = CloseHandle(file_handle);
    }
    outcome
}

pub fn authenticode_signature(path: &std::path::Path) -> Result<AuthenticodeSignature, String> {
    use windows_sys::Win32::Security::WinTrust::{
        WINTRUST_ACTION_GENERIC_VERIFY_V2, WINTRUST_DATA, WINTRUST_DATA_0, WINTRUST_FILE_INFO,
        WTD_CHOICE_FILE, WTD_REVOCATION_CHECK_NONE, WTD_REVOKE_NONE, WTD_STATEACTION_VERIFY,
        WTD_UI_NONE,
    };

    let wide_path: Vec<u16> = path
        .as_os_str()
        .encode_wide()
        .chain(std::iter::once(0))
        .collect();
    let mut file_info = WINTRUST_FILE_INFO {
        cbStruct: std::mem::size_of::<WINTRUST_FILE_INFO>() as u32,
        pcwszFilePath: wide_path.as_ptr(),
        hFile: std::ptr::null_mut(),
        pgKnownSubject: std::ptr::null_mut(),
    };
    let mut action = WINTRUST_ACTION_GENERIC_VERIFY_V2;
    let mut data = WINTRUST_DATA {
        cbStruct: std::mem::size_of::<WINTRUST_DATA>() as u32,
        dwUIChoice: WTD_UI_NONE,
        fdwRevocationChecks: WTD_REVOKE_NONE,
        dwUnionChoice: WTD_CHOICE_FILE,
        Anonymous: WINTRUST_DATA_0 {
            pFile: &mut file_info,
        },
        dwStateAction: WTD_STATEACTION_VERIFY,
        dwProvFlags: WTD_REVOCATION_CHECK_NONE,
        ..Default::default()
    };
    let mut embedded_code = win_verify_trust_call(&mut data, &mut action) as u32;
    let mut signer_thumbprint = win_verify_trust_thumbprint(data.hWVTStateData);
    win_verify_trust_close(&mut data, &mut action);
    if embedded_code == 0
        && let Some(code) = revoked_code(&data, &mut action)
    {
        embedded_code = code as u32;
    }

    // Windows system binaries (and some legacy vendor launchers) are catalog
    // signed rather than carrying an embedded signature. WinVerifyTrust only
    // checks the embedded signature for WTD_CHOICE_FILE, so when no embedded
    // signature exists, resolve the system catalog by file hash and verify it.
    let verify_code = if embedded_code == 0x800B_0100 {
        if let Some((catalog_code, catalog_thumbprint)) =
            win_verify_catalog_signature(&wide_path, &mut action)
        {
            signer_thumbprint = catalog_thumbprint;
            catalog_code as u32
        } else {
            embedded_code
        }
    } else {
        embedded_code
    };
    let valid = verify_code == 0;
    Ok(AuthenticodeSignature {
        valid,
        status: signature_status(verify_code).to_string(),
        signer_thumbprint,
    })
}

#[derive(Clone, Copy, Debug, Eq, PartialEq, serde::Serialize, serde::Deserialize)]
pub struct WindowsOsVersion {
    pub major: u32,
    pub minor: u32,
    pub build: u32,
}

fn rtl_os_version() -> Option<WindowsOsVersion> {
    #[repr(C)]
    struct RtlOsVersionInfo {
        os_version_info_size: u32,
        major_version: u32,
        minor_version: u32,
        build_number: u32,
        platform_id: u32,
        csd_version: [u16; 128],
    }
    type RtlGetVersion = unsafe extern "system" fn(*mut RtlOsVersionInfo) -> i32;
    // SAFETY: GetModuleHandleW on the already-loaded ntdll never fails;
    // the out buffer is a valid, correctly sized RTL_OSVERSIONINFOW.
    unsafe {
        let wide: Vec<u16> = "ntdll.dll\0".encode_utf16().collect();
        let module = windows_sys::Win32::System::LibraryLoader::GetModuleHandleW(wide.as_ptr());
        if module.is_null() {
            return None;
        }
        let name = windows_sys::s!("RtlGetVersion");
        let symbol = windows_sys::Win32::System::LibraryLoader::GetProcAddress(module, name);
        let symbol = symbol?;
        let rtl_get_version: RtlGetVersion = std::mem::transmute(symbol);
        let mut info: RtlOsVersionInfo = std::mem::zeroed();
        info.os_version_info_size = std::mem::size_of::<RtlOsVersionInfo>() as u32;
        if rtl_get_version(&mut info as *mut _) == 0 && info.build_number > 0 {
            Some(WindowsOsVersion {
                major: info.major_version,
                minor: info.minor_version,
                build: info.build_number,
            })
        } else {
            None
        }
    }
}

pub fn os_version() -> Option<WindowsOsVersion> {
    rtl_os_version()
}

pub fn os_build_number() -> Option<u32> {
    rtl_os_version().map(|version| version.build)
}

fn validate_registry_delete_path(key_path: &str) -> Result<(), RegistryDeleteError> {
    let normalized = key_path.replace('/', "\\").trim_matches('\\').to_string();
    let lower = normalized.to_ascii_lowercase();
    let Some((root, relative)) = lower.split_once('\\') else {
        return Err(RegistryDeleteError::UnsafePath(key_path.into()));
    };
    if !matches!(
        root,
        "hklm" | "hkcu" | "hkey_local_machine" | "hkey_current_user"
    ) {
        return Err(RegistryDeleteError::UnsafePath(key_path.into()));
    }
    let components = relative.split('\\').filter(|part| !part.is_empty()).count();
    if components < 2 {
        return Err(RegistryDeleteError::UnsafePath(key_path.into()));
    }
    let broad_roots = [
        "software",
        r"software\classes",
        r"software\microsoft",
        r"software\microsoft\windows",
        "system",
        r"system\currentcontrolset",
    ];
    if broad_roots.contains(&relative) {
        return Err(RegistryDeleteError::UnsafePath(key_path.into()));
    }
    Ok(())
}

pub fn registry_key_exists(view: &RegistryView, key_path: &str) -> Result<bool, String> {
    validate_registry_delete_path(key_path).map_err(|error| error.to_string())?;
    match open_registry_path_raw(view, key_path, false) {
        Ok(_) => Ok(true),
        Err(error) if registry_error_is_not_found(&error) => Ok(false),
        Err(error) => Err(error.to_string()),
    }
}

/// Never recurse into subkeys created after preview.
pub fn delete_reviewed_registry_leaf(
    target: &wcleaner_core::ReviewedSource,
) -> Result<bool, String> {
    let wcleaner_core::ReviewedSource::RegistryKey { path, view, sha256 } = target else {
        return Err("not an exclusively owned registry leaf".into());
    };
    validate_registry_delete_path(path).map_err(|e| e.to_string())?;
    let (root, relative) = registry_root_parts(path)?;
    let transaction = windows_registry::Transaction::new().map_err(|e| e.to_string())?;
    // Compare the leaf inside the same registry transaction as the delete.
    let mut options = root.options();
    options.read().transaction(&transaction);
    match view {
        RegistryView::X64 => options.wow64_64(),
        RegistryView::X86 => options.wow64_32(),
    };
    let key = options.open(&relative).map_err(|e| e.to_string())?;
    let Ok(snapshot) = snapshot_registry_key_recursive(&key, path, view, 0, &mut 0, 0, 100_000)
    else {
        return Ok(false);
    };
    if approval_fingerprint(&serde_json::to_vec_pretty(&snapshot).map_err(|e| e.to_string())?)
        != *sha256
    {
        return Ok(false);
    }
    drop(key);
    delete_registry_key_transacted(root, &relative, registry_view_access(view), &transaction)?;
    transaction.commit().map_err(|e| e.to_string())?;
    Ok(true)
}

/// Delete one key that has neither values nor subkeys. `false` means that it
/// holds something and stays.
fn delete_registry_key_if_empty(view: &RegistryView, key_path: &str) -> Result<bool, String> {
    validate_registry_delete_path(key_path).map_err(|e| e.to_string())?;
    let (root, relative) = registry_root_parts(key_path)?;
    let transaction = windows_registry::Transaction::new().map_err(|e| e.to_string())?;
    let mut options = root.options();
    options.read().transaction(&transaction);
    match view {
        RegistryView::X64 => options.wow64_64(),
        RegistryView::X86 => options.wow64_32(),
    };
    let key = options.open(&relative).map_err(|e| e.to_string())?;
    if key.keys().map_err(|e| e.to_string())?.next().is_some()
        || key.values().map_err(|e| e.to_string())?.next().is_some()
    {
        return Ok(false);
    }
    drop(key);
    delete_registry_key_transacted(root, &relative, registry_view_access(view), &transaction)?;
    transaction.commit().map_err(|e| e.to_string())?;
    Ok(true)
}

pub fn delete_registry_key(view: &RegistryView, key_path: &str) -> Result<(), RegistryDeleteError> {
    validate_registry_delete_path(key_path)?;
    match open_registry_path_raw(view, key_path, false) {
        Ok(_) => {}
        Err(error) if registry_error_is_not_found(&error) => return Ok(()),
        Err(error) => return Err(RegistryDeleteError::Delete(error.to_string())),
    }
    let normalized = key_path.replace('/', "\\").trim_matches('\\').to_string();
    let Some((parent_path, leaf)) = normalized.rsplit_once('\\') else {
        return Err(RegistryDeleteError::UnsafePath(key_path.into()));
    };
    let parent =
        open_registry_path_write(view, parent_path).map_err(RegistryDeleteError::Delete)?;
    parent.remove_tree(leaf).map_err(|error| {
        if registry_error_is_not_found(&error) {
            RegistryDeleteError::Delete("registry key disappeared before deletion".into())
        } else {
            RegistryDeleteError::Delete(error.to_string())
        }
    })
}

pub fn registry_value_exists(
    view: &RegistryView,
    key_path: &str,
    value_name: &str,
) -> Result<bool, String> {
    validate_registry_delete_path(key_path).map_err(|error| error.to_string())?;
    let key = match open_registry_path_raw(view, key_path, false) {
        Ok(key) => key,
        Err(error) if registry_error_is_not_found(&error) => return Ok(false),
        Err(error) => return Err(error.to_string()),
    };
    let mut values = key.values().map_err(|error| error.to_string())?;
    Ok(values.any(|(name, _)| name.eq_ignore_ascii_case(value_name)))
}

pub fn delete_registry_value(
    view: &RegistryView,
    key_path: &str,
    value_name: &str,
) -> Result<(), RegistryDeleteError> {
    validate_registry_delete_path(key_path)?;
    let readable = match open_registry_path_raw(view, key_path, false) {
        Ok(key) => key,
        Err(error) if registry_error_is_not_found(&error) => return Ok(()),
        Err(error) => return Err(RegistryDeleteError::Delete(error.to_string())),
    };
    let mut values = readable
        .values()
        .map_err(|error| RegistryDeleteError::Delete(error.to_string()))?;
    if !values.any(|(name, _)| name.eq_ignore_ascii_case(value_name)) {
        return Ok(());
    }
    let key = open_registry_path_write(view, key_path).map_err(RegistryDeleteError::Delete)?;
    key.remove_value(value_name).map_err(|error| {
        if registry_error_is_not_found(&error) {
            RegistryDeleteError::Delete("registry value disappeared before deletion".into())
        } else {
            RegistryDeleteError::Delete(error.to_string())
        }
    })
}

fn registry_error_is_not_found(error: &windows_result::Error) -> bool {
    matches!(error.code().0, -2147024894 | -2147024893)
}

fn open_registry_path_write(view: &RegistryView, key_path: &str) -> Result<Key, String> {
    open_registry_path_raw(view, key_path, true).map_err(|error| error.to_string())
}

fn open_registry_path_raw(
    view: &RegistryView,
    key_path: &str,
    write: bool,
) -> windows_registry::Result<Key> {
    let normalized = key_path
        .replace('/', "\\")
        .to_ascii_lowercase()
        .replacen("hkey_local_machine\\", "hklm\\", 1)
        .replacen("hkey_current_user\\", "hkcu\\", 1);
    let (root, relative) = if let Some(relative) = normalized.strip_prefix("hklm\\") {
        (LOCAL_MACHINE, relative)
    } else if let Some(relative) = normalized.strip_prefix("hkcu\\") {
        (CURRENT_USER, relative)
    } else {
        return Err(windows_result::Error::new(
            windows_result::HRESULT(-2147024809),
            "registry path must start with HKLM/HKEY_LOCAL_MACHINE or HKCU/HKEY_CURRENT_USER",
        ));
    };
    let mut options = root.options();
    options.read();
    if write {
        options.write();
    }
    match view {
        RegistryView::X64 => options.wow64_64(),
        RegistryView::X86 => options.wow64_32(),
    };
    options.open(relative)
}

fn registry_root_parts(key_path: &str) -> Result<(&'static windows_registry::Key, String), String> {
    let normalized = key_path.replace('/', "\\").to_ascii_lowercase();
    let aliased = normalized
        .replacen("hkey_local_machine\\", "hklm\\", 1)
        .replacen("hkey_current_user\\", "hkcu\\", 1);
    if aliased.starts_with("hklm\\") {
        let (_, relative) = aliased.split_once('\\').unwrap();
        return Ok((LOCAL_MACHINE, relative.to_string()));
    }
    if aliased.starts_with("hkcu\\") {
        let (_, relative) = aliased.split_once('\\').unwrap();
        return Ok((CURRENT_USER, relative.to_string()));
    }
    Err("registry path must start with HKLM/HKEY_LOCAL_MACHINE or HKCU/HKEY_CURRENT_USER".into())
}

fn registry_view_access(view: &RegistryView) -> u32 {
    match view {
        RegistryView::X64 => windows_sys::Win32::System::Registry::KEY_WOW64_64KEY,
        RegistryView::X86 => windows_sys::Win32::System::Registry::KEY_WOW64_32KEY,
    }
}

fn snapshot_registry_key_recursive(
    key: &Key,
    key_path: &str,
    view: &RegistryView,
    depth: usize,
    entries: &mut usize,
    max_depth: usize,
    max_entries: usize,
) -> Result<wcleaner_backup::registry::RegistryKeySnapshot, String> {
    if depth > max_depth || *entries >= max_entries {
        return Err("registry backup depth or entry bound exceeded".into());
    }
    *entries += 1;
    let mut values = Vec::new();
    for (name, value) in key.values().map_err(|error| error.to_string())? {
        values.push(wcleaner_backup::registry::RegistryValueSnapshot {
            name,
            data: registry_value_snapshot(value)?,
        });
    }
    values.sort_by_key(|value| value.name.to_lowercase());
    let mut subkeys = std::collections::BTreeMap::new();
    for name in key.keys().map_err(|error| error.to_string())? {
        let child_path = format!("{}\\{}", key_path.trim_end_matches('\\'), name);
        let child = key.open(&name).map_err(|error| error.to_string())?;
        subkeys.insert(
            name,
            snapshot_registry_key_recursive(
                &child,
                &child_path,
                view,
                depth + 1,
                entries,
                max_depth,
                max_entries,
            )?,
        );
    }
    Ok(wcleaner_backup::registry::RegistryKeySnapshot {
        key_path: key_path.into(),
        view: view.clone(),
        security_descriptor_sddl: capture_registry_key_sddl(key).ok(),
        values,
        subkeys,
    })
}

fn windows_account_identity() -> String {
    let user = std::env::var("USERNAME").unwrap_or_else(|_| "unknown-user".into());
    match std::env::var("USERDOMAIN") {
        Ok(domain) if !domain.trim().is_empty() => format!("{domain}\\{user}"),
        _ => user,
    }
}

fn capture_registry_key_sddl(key: &Key) -> Result<String, String> {
    capture_registry_key_sddl_raw(key.as_raw())
}

fn capture_registry_key_sddl_raw(
    raw_key: windows_sys::Win32::System::Registry::HKEY,
) -> Result<String, String> {
    use windows::Win32::Foundation::{HANDLE, HLOCAL, LocalFree};
    use windows::Win32::Security::Authorization::{
        ConvertSecurityDescriptorToStringSecurityDescriptorW, GetSecurityInfo, SE_REGISTRY_KEY,
    };
    use windows::Win32::Security::{
        DACL_SECURITY_INFORMATION, GROUP_SECURITY_INFORMATION, OWNER_SECURITY_INFORMATION,
        PSECURITY_DESCRIPTOR,
    };
    use windows::core::PWSTR;

    let security_information =
        OWNER_SECURITY_INFORMATION | GROUP_SECURITY_INFORMATION | DACL_SECURITY_INFORMATION;
    let mut descriptor = PSECURITY_DESCRIPTOR(std::ptr::null_mut());
    // SAFETY: `raw_key` is a live open HKEY handle and `descriptor` is a
    // valid output pointer for a LocalAlloc security descriptor freed below.
    let result = unsafe {
        GetSecurityInfo(
            HANDLE(raw_key),
            SE_REGISTRY_KEY,
            security_information,
            None,
            None,
            None,
            None,
            Some(&mut descriptor),
        )
    };
    if result.0 != 0 {
        return Err(std::io::Error::from_raw_os_error(result.0 as i32).to_string());
    }
    let mut sddl = PWSTR(std::ptr::null_mut());
    // SAFETY: `descriptor` is valid until freed below; `sddl` receives a
    // LocalAlloc UTF-16 string freed after conversion.
    let conversion = unsafe {
        ConvertSecurityDescriptorToStringSecurityDescriptorW(
            descriptor,
            1,
            security_information,
            &mut sddl,
            None,
        )
    };
    if let Err(error) = conversion {
        unsafe {
            let _ = LocalFree(Some(HLOCAL(descriptor.0)));
        }
        return Err(error.to_string());
    }
    // SAFETY: `sddl` points to a null-terminated UTF-16 string allocated by
    // ConvertSecurityDescriptorToStringSecurityDescriptorW.
    let value = unsafe { sddl.to_string() }.map_err(|error| error.to_string())?;
    unsafe {
        let _ = LocalFree(Some(HLOCAL(sddl.0.cast())));
        let _ = LocalFree(Some(HLOCAL(descriptor.0)));
    }
    Ok(value)
}

struct OwnedRegistryHkey(windows_sys::Win32::System::Registry::HKEY);

impl Drop for OwnedRegistryHkey {
    fn drop(&mut self) {
        if !self.0.is_null() {
            // SAFETY: `self.0` is an owned HKEY returned by RegOpenKeyExW or
            // RegCreateKeyExW and closed once on drop.
            unsafe {
                let _ = windows_sys::Win32::System::Registry::RegCloseKey(self.0);
            }
        }
    }
}

fn registry_view_sam_flags(view: &RegistryView) -> u32 {
    match view {
        RegistryView::X64 => windows_sys::Win32::System::Registry::KEY_WOW64_64KEY,
        RegistryView::X86 => windows_sys::Win32::System::Registry::KEY_WOW64_32KEY,
    }
}

fn open_registry_path_for_security(
    view: &RegistryView,
    key_path: &str,
) -> Result<OwnedRegistryHkey, String> {
    let (root, relative) = registry_root_parts(key_path)?;
    let relative_wide = registry_wide(&relative);
    let view_flags = registry_view_sam_flags(view);
    let full_access = windows_sys::Win32::Storage::FileSystem::WRITE_DAC
        | windows_sys::Win32::Storage::FileSystem::WRITE_OWNER
        | view_flags;
    let mut handle: windows_sys::Win32::System::Registry::HKEY = std::ptr::null_mut();
    // SAFETY: `root.as_raw()` is a predefined HKEY, `relative_wide` is a
    // null-terminated UTF-16 subkey path, and `handle` receives the opened key.
    let status = unsafe {
        windows_sys::Win32::System::Registry::RegOpenKeyExW(
            root.as_raw(),
            relative_wide.as_ptr(),
            0,
            full_access,
            &mut handle,
        )
    };
    if status == 0 {
        return Ok(OwnedRegistryHkey(handle));
    }
    if status == windows_sys::Win32::Foundation::ERROR_ACCESS_DENIED {
        let dacl_access = windows_sys::Win32::Storage::FileSystem::WRITE_DAC | view_flags;
        // SAFETY: Same preconditions as above, requesting DACL-only write access.
        let fallback_status = unsafe {
            windows_sys::Win32::System::Registry::RegOpenKeyExW(
                root.as_raw(),
                relative_wide.as_ptr(),
                0,
                dacl_access,
                &mut handle,
            )
        };
        if fallback_status == 0 {
            return Ok(OwnedRegistryHkey(handle));
        }
        return Err(std::io::Error::from_raw_os_error(fallback_status as i32).to_string());
    }
    Err(std::io::Error::from_raw_os_error(status as i32).to_string())
}

fn apply_registry_key_sddl_raw(
    raw_key: windows_sys::Win32::System::Registry::HKEY,
    sddl: &str,
) -> Result<(), String> {
    use windows::Win32::Foundation::{HANDLE, HLOCAL, LocalFree};
    use windows::Win32::Security::Authorization::{
        ConvertStringSecurityDescriptorToSecurityDescriptorW, SE_REGISTRY_KEY, SetSecurityInfo,
    };
    use windows::Win32::Security::{
        ACL, DACL_SECURITY_INFORMATION, GROUP_SECURITY_INFORMATION, GetSecurityDescriptorDacl,
        GetSecurityDescriptorGroup, GetSecurityDescriptorOwner, OWNER_SECURITY_INFORMATION,
        PSECURITY_DESCRIPTOR, PSID,
    };
    use windows::core::{BOOL, PCWSTR};

    let sddl_wide = registry_wide(sddl);
    let mut descriptor = PSECURITY_DESCRIPTOR(std::ptr::null_mut());
    // SAFETY: `sddl_wide` is null-terminated UTF-16 and `descriptor` receives a
    // LocalAlloc allocation freed after SetSecurityInfo finishes.
    unsafe {
        ConvertStringSecurityDescriptorToSecurityDescriptorW(
            PCWSTR(sddl_wide.as_ptr()),
            1,
            &mut descriptor,
            None,
        )
    }
    .map_err(|error| error.to_string())?;

    let mut owner = PSID(std::ptr::null_mut());
    let mut owner_defaulted = BOOL(0);
    let mut group = PSID(std::ptr::null_mut());
    let mut group_defaulted = BOOL(0);
    let mut dacl_present = BOOL(0);
    let mut dacl: *mut ACL = std::ptr::null_mut();
    let mut dacl_defaulted = BOOL(0);
    // SAFETY: `descriptor` is valid and all component pointers borrow it until
    // LocalFree below.
    let component_result = unsafe {
        GetSecurityDescriptorOwner(descriptor, &mut owner, &mut owner_defaulted)
            .and_then(|_| GetSecurityDescriptorGroup(descriptor, &mut group, &mut group_defaulted))
            .and_then(|_| {
                GetSecurityDescriptorDacl(
                    descriptor,
                    &mut dacl_present,
                    &mut dacl,
                    &mut dacl_defaulted,
                )
            })
    };
    if let Err(error) = component_result {
        unsafe {
            let _ = LocalFree(Some(HLOCAL(descriptor.0)));
        }
        return Err(error.to_string());
    }

    let dacl_opt = if dacl_present.0 != 0 {
        Some(dacl.cast_const())
    } else {
        None
    };
    // SAFETY: `raw_key` is a live open HKEY handle and component pointers
    // borrow `descriptor` until after SetSecurityInfo returns.
    let result = unsafe {
        SetSecurityInfo(
            HANDLE(raw_key),
            SE_REGISTRY_KEY,
            OWNER_SECURITY_INFORMATION | GROUP_SECURITY_INFORMATION | DACL_SECURITY_INFORMATION,
            Some(owner),
            Some(group),
            dacl_opt,
            None,
        )
    };
    let final_result = if result.0 == 0 {
        Ok(())
    } else if result.0 == windows_sys::Win32::Foundation::ERROR_INVALID_OWNER
        || result.0 == windows_sys::Win32::Foundation::ERROR_ACCESS_DENIED
    {
        // SAFETY: Fall back to applying DACL-only when the caller lacks
        // SeRestorePrivilege/WRITE_OWNER for owner reassignment.
        let dacl_only = unsafe {
            SetSecurityInfo(
                HANDLE(raw_key),
                SE_REGISTRY_KEY,
                DACL_SECURITY_INFORMATION,
                None,
                None,
                dacl_opt,
                None,
            )
        };
        if dacl_only.0 == 0 {
            Ok(())
        } else {
            Err(std::io::Error::from_raw_os_error(dacl_only.0 as i32).to_string())
        }
    } else {
        Err(std::io::Error::from_raw_os_error(result.0 as i32).to_string())
    };
    unsafe {
        let _ = LocalFree(Some(HLOCAL(descriptor.0)));
    }
    final_result
}

fn apply_registry_snapshot_security(
    snapshot: &wcleaner_backup::registry::RegistryKeySnapshot,
) -> Result<(), String> {
    if let Some(sddl) = &snapshot.security_descriptor_sddl {
        let key = open_registry_path_for_security(&snapshot.view, &snapshot.key_path)?;
        apply_registry_key_sddl_raw(key.0, sddl)?;
    }
    for child in snapshot.subkeys.values() {
        apply_registry_snapshot_security(child)?;
    }
    Ok(())
}

fn enable_process_privilege(privilege_name: windows::core::PCWSTR) -> Result<(), String> {
    use windows::Win32::Foundation::{
        CloseHandle, ERROR_NOT_ALL_ASSIGNED, GetLastError, HANDLE, LUID,
    };
    use windows::Win32::Security::{
        AdjustTokenPrivileges, LUID_AND_ATTRIBUTES, LookupPrivilegeValueW, SE_PRIVILEGE_ENABLED,
        TOKEN_ADJUST_PRIVILEGES, TOKEN_PRIVILEGES, TOKEN_QUERY,
    };

    let mut token = HANDLE::default();
    // SAFETY: Current process pseudo-handle is valid; `token` is closed before
    // returning.
    unsafe {
        OpenProcessToken(
            GetCurrentProcess(),
            TOKEN_ADJUST_PRIVILEGES | TOKEN_QUERY,
            &mut token,
        )
    }
    .map_err(|error| error.to_string())?;

    let mut luid = LUID::default();
    // SAFETY: `privilege_name` is a static null-terminated UTF-16 constant and
    // `luid` is a valid output pointer.
    let lookup = unsafe { LookupPrivilegeValueW(None, privilege_name, &mut luid) };
    if let Err(error) = lookup {
        unsafe {
            let _ = CloseHandle(token);
        }
        return Err(error.to_string());
    }

    let privileges = TOKEN_PRIVILEGES {
        PrivilegeCount: 1,
        Privileges: [LUID_AND_ATTRIBUTES {
            Luid: luid,
            Attributes: SE_PRIVILEGE_ENABLED,
        }],
    };
    // SAFETY: `token` is a valid process token handle and `privileges` points
    // to a single initialized TOKEN_PRIVILEGES entry.
    let adjust = unsafe { AdjustTokenPrivileges(token, false, Some(&privileges), 0, None, None) };
    let last_error = unsafe { GetLastError() };
    unsafe {
        let _ = CloseHandle(token);
    }
    adjust.map_err(|error| error.to_string())?;
    if last_error == ERROR_NOT_ALL_ASSIGNED {
        return Err(
            "required registry backup/restore privilege is not assigned to this token".into(),
        );
    }
    Ok(())
}

fn open_hive_key_for_export(
    view: &RegistryView,
    key_path: &str,
) -> Result<OwnedRegistryHkey, String> {
    let normalized = key_path.trim().replace('/', "\\");
    let lower = normalized.to_ascii_lowercase();
    let (root, relative) = if lower == "hkcu" || lower == "hkey_current_user" {
        (CURRENT_USER, "")
    } else if lower == "hklm" || lower == "hkey_local_machine" {
        (LOCAL_MACHINE, "")
    } else if lower == "hku" || lower == "hkey_users" {
        (windows_registry::USERS, "")
    } else if let Some(rel) = lower
        .strip_prefix("hklm\\")
        .or_else(|| lower.strip_prefix("hkey_local_machine\\"))
    {
        (LOCAL_MACHINE, &normalized[normalized.len() - rel.len()..])
    } else if let Some(rel) = lower
        .strip_prefix("hkcu\\")
        .or_else(|| lower.strip_prefix("hkey_current_user\\"))
    {
        (CURRENT_USER, &normalized[normalized.len() - rel.len()..])
    } else if let Some(rel) = lower
        .strip_prefix("hku\\")
        .or_else(|| lower.strip_prefix("hkey_users\\"))
    {
        (
            windows_registry::USERS,
            &normalized[normalized.len() - rel.len()..],
        )
    } else {
        return Err(format!("unsupported registry hive path: {key_path}"));
    };
    let relative_wide = registry_wide(relative);
    let access = windows_sys::Win32::System::Registry::KEY_READ | registry_view_sam_flags(view);
    let mut handle: windows_sys::Win32::System::Registry::HKEY = std::ptr::null_mut();
    // SAFETY: `SeBackupPrivilege` is enabled by the caller before opening;
    // `REG_OPTION_BACKUP_RESTORE` opens protected hives (such as SAM/SECURITY)
    // in backup mode without modifying the key. `handle` is owned and closed on
    // drop via `OwnedRegistryHkey`.
    let status = unsafe {
        windows_sys::Win32::System::Registry::RegCreateKeyExW(
            root.as_raw(),
            relative_wide.as_ptr(),
            0,
            std::ptr::null(),
            windows_sys::Win32::System::Registry::REG_OPTION_BACKUP_RESTORE,
            access,
            std::ptr::null(),
            &mut handle,
            std::ptr::null_mut(),
        )
    };
    if status != 0 {
        return Err(std::io::Error::from_raw_os_error(status as i32).to_string());
    }
    Ok(OwnedRegistryHkey(handle))
}

#[derive(Default)]
pub struct WindowsRegistryHiveIo;

impl wcleaner_backup::registry::RegistryHiveIo for WindowsRegistryHiveIo {
    fn machine_fingerprint(&self) -> String {
        use wcleaner_backup::registry::RegistryBackupIo as _;
        WindowsRegistryBackupIo::default().machine_fingerprint()
    }

    fn account_identity(&self) -> String {
        windows_account_identity()
    }

    fn export_hive(
        &self,
        target: &wcleaner_backup::registry::RegistryHiveTarget,
        destination_file: &std::path::Path,
    ) -> Result<wcleaner_backup::registry::ExportedRegistryHive, String> {
        enable_process_privilege(windows::Win32::Security::SE_BACKUP_NAME)?;
        let key = open_hive_key_for_export(&target.view, &target.source_key_path)?;
        let sddl = capture_registry_key_sddl_raw(key.0).ok();
        let dest_wide = registry_wide(&destination_file.to_string_lossy());
        // SAFETY: `key.0` is an open HKEY handle, `dest_wide` is a
        // null-terminated UTF-16 path outliving the call, and security
        // attributes are null (default).
        let status = unsafe {
            windows_sys::Win32::System::Registry::RegSaveKeyExW(
                key.0,
                dest_wide.as_ptr(),
                std::ptr::null(),
                windows_sys::Win32::System::Registry::REG_LATEST_FORMAT,
            )
        };
        if status != 0 {
            return Err(format!(
                "RegSaveKeyExW failed for {}: {}",
                target.source_key_path,
                std::io::Error::from_raw_os_error(status as i32)
            ));
        }
        Ok(wcleaner_backup::registry::ExportedRegistryHive {
            format: wcleaner_backup::registry::RegistryHiveFormat::WindowsRegf,
            security_descriptor_sddl: sddl,
        })
    }

    fn restore_hive_to_disposable_target(
        &mut self,
        artifact: &wcleaner_backup::registry::RegistryHiveArtifact,
        hive_file: &std::path::Path,
        rehearsal_key_path: &str,
    ) -> Result<wcleaner_backup::registry::RegistryHiveRehearsalItem, String> {
        wcleaner_backup::registry::validate_rehearsal_root(rehearsal_key_path)
            .map_err(|error| error.to_string())?;
        enable_process_privilege(windows::Win32::Security::SE_RESTORE_NAME)?;
        let (root, relative) = registry_root_parts(rehearsal_key_path)?;
        let relative_wide = registry_wide(&relative);
        let access = windows_sys::Win32::System::Registry::KEY_READ
            | windows_sys::Win32::System::Registry::KEY_WRITE
            | windows_sys::Win32::Storage::FileSystem::WRITE_DAC
            | windows_sys::Win32::Storage::FileSystem::WRITE_OWNER
            | registry_view_sam_flags(&artifact.view);
        let mut handle: windows_sys::Win32::System::Registry::HKEY = std::ptr::null_mut();
        let mut disposition: u32 = 0;
        // SAFETY: `root.as_raw()` is a predefined HKEY, `relative_wide` is a
        // null-terminated UTF-16 subkey path, and `handle`/`disposition` are
        // valid output pointers. `OwnedRegistryHkey` closes `handle` on drop.
        let create_status = unsafe {
            windows_sys::Win32::System::Registry::RegCreateKeyExW(
                root.as_raw(),
                relative_wide.as_ptr(),
                0,
                std::ptr::null(),
                0,
                access,
                std::ptr::null(),
                &mut handle,
                &mut disposition,
            )
        };
        if create_status != 0 {
            return Err(format!(
                "RegCreateKeyExW failed for disposable rehearsal key {}: {}",
                rehearsal_key_path,
                std::io::Error::from_raw_os_error(create_status as i32)
            ));
        }
        let owned_key = OwnedRegistryHkey(handle);
        if disposition != windows_sys::Win32::System::Registry::REG_CREATED_NEW_KEY {
            return Err(format!(
                "disposable rehearsal target already exists; refusing to overwrite: {rehearsal_key_path}"
            ));
        }
        let hive_wide = registry_wide(&hive_file.to_string_lossy());
        // SAFETY: `owned_key.0` is a newly created writable disposable HKEY
        // handle and `hive_wide` is a null-terminated UTF-16 path outliving
        // the call.
        let status = unsafe {
            windows_sys::Win32::System::Registry::RegRestoreKeyW(
                owned_key.0,
                hive_wide.as_ptr(),
                windows_sys::Win32::System::Registry::REG_FORCE_RESTORE as u32,
            )
        };
        if status != 0 {
            return Err(format!(
                "RegRestoreKeyW failed for {}: {}",
                rehearsal_key_path,
                std::io::Error::from_raw_os_error(status as i32)
            ));
        }
        let permissions_restored = if let Some(sddl) = &artifact.security_descriptor_sddl {
            apply_registry_key_sddl_raw(owned_key.0, sddl).is_ok()
        } else {
            false
        };
        let mut subkey_count: u32 = 0;
        let mut value_count: u32 = 0;
        // SAFETY: `owned_key.0` is an open HKEY with KEY_READ access; all
        // optional out-pointers are null and `subkey_count`/`value_count` are
        // valid output pointers. Querying the already-open handle avoids
        // reopening against a restored restrictive ACL.
        let query_status = unsafe {
            windows_sys::Win32::System::Registry::RegQueryInfoKeyW(
                owned_key.0,
                std::ptr::null_mut(),
                std::ptr::null_mut(),
                std::ptr::null(),
                &mut subkey_count,
                std::ptr::null_mut(),
                std::ptr::null_mut(),
                &mut value_count,
                std::ptr::null_mut(),
                std::ptr::null_mut(),
                std::ptr::null_mut(),
                std::ptr::null_mut(),
            )
        };
        let (restored_value_count, restored_subkey_count) = if query_status == 0 {
            (value_count as usize, subkey_count as usize)
        } else {
            (0, 0)
        };
        Ok(wcleaner_backup::registry::RegistryHiveRehearsalItem {
            hive_name: artifact.hive_name.clone(),
            rehearsal_key_path: rehearsal_key_path.into(),
            view: artifact.view.clone(),
            verified: true,
            restored_value_count,
            restored_subkey_count,
            permissions_restored,
            detail: "restored hive into disposable rehearsal key with RegRestoreKeyW".into(),
        })
    }
}

fn registry_value_snapshot(
    value: windows_registry::Value,
) -> Result<wcleaner_backup::registry::RegistryValueData, String> {
    let ty = value.ty();
    match ty {
        windows_registry::Type::String => String::try_from(value)
            .map(wcleaner_backup::registry::RegistryValueData::String)
            .map_err(|error| error.to_string()),
        windows_registry::Type::ExpandString => String::try_from(value)
            .map(wcleaner_backup::registry::RegistryValueData::ExpandString)
            .map_err(|error| error.to_string()),
        windows_registry::Type::MultiString => Vec::<String>::try_from(value)
            .map(wcleaner_backup::registry::RegistryValueData::MultiString)
            .map_err(|error| error.to_string()),
        windows_registry::Type::U32 => u32::try_from(value)
            .map(wcleaner_backup::registry::RegistryValueData::U32)
            .map_err(|error| error.to_string()),
        windows_registry::Type::U64 => u64::try_from(value)
            .map(wcleaner_backup::registry::RegistryValueData::U64)
            .map_err(|error| error.to_string()),
        windows_registry::Type::Bytes => Ok(wcleaner_backup::registry::RegistryValueData::Bytes(
            value.as_ref().to_vec(),
        )),
        windows_registry::Type::Other(kind) => {
            Ok(wcleaner_backup::registry::RegistryValueData::Other {
                kind,
                data: value.as_ref().to_vec(),
            })
        }
    }
}

fn collect_registry_paths(
    key: &Key,
    relative: &str,
    output: &mut Vec<String>,
) -> Result<(), String> {
    output.push(relative.into());
    for name in key.keys().map_err(|error| error.to_string())? {
        let child = key.open(&name).map_err(|error| error.to_string())?;
        collect_registry_paths(&child, &format!("{relative}\\{name}"), output)?;
    }
    Ok(())
}

fn registry_wide(value: &str) -> Vec<u16> {
    value.encode_utf16().chain(std::iter::once(0)).collect()
}

fn delete_registry_key_transacted(
    root: &Key,
    relative: &str,
    access: u32,
    transaction: &windows_registry::Transaction,
) -> Result<(), String> {
    let wide = registry_wide(relative);
    // SAFETY: `wide` is a null-terminated UTF-16 buffer that outlives the
    // call. The key and transaction handles are valid borrowed handles and
    // the extended parameter is absent.
    let result = unsafe {
        windows_sys::Win32::System::Registry::RegDeleteKeyTransactedW(
            root.as_raw(),
            wide.as_ptr(),
            access,
            0,
            transaction.as_raw(),
            std::ptr::null(),
        )
    };
    if result == windows_sys::Win32::Foundation::ERROR_FILE_NOT_FOUND {
        return Ok(());
    }
    if result != 0 {
        return Err(std::io::Error::from_raw_os_error(result as i32).to_string());
    }
    Ok(())
}

fn create_registry_key_transacted(
    parent: &Key,
    relative: &str,
    access: u32,
    transaction: &windows_registry::Transaction,
) -> Result<Key, String> {
    let mut options = parent.options();
    options.read().write().create().transaction(transaction);
    if access == windows_sys::Win32::System::Registry::KEY_WOW64_64KEY {
        options.wow64_64();
    } else {
        options.wow64_32();
    }
    options.open(relative).map_err(|error| error.to_string())
}

fn write_registry_snapshot(
    key: &Key,
    snapshot: &wcleaner_backup::registry::RegistryKeySnapshot,
    access: u32,
    transaction: &windows_registry::Transaction,
) -> Result<(), String> {
    for value in &snapshot.values {
        write_registry_value(key, value)?;
    }
    for (name, child_snapshot) in &snapshot.subkeys {
        let child = create_registry_key_transacted(key, name, access, transaction)?;
        write_registry_snapshot(&child, child_snapshot, access, transaction)?;
    }
    Ok(())
}

fn write_registry_value(
    key: &Key,
    value: &wcleaner_backup::registry::RegistryValueSnapshot,
) -> Result<(), String> {
    use wcleaner_backup::registry::RegistryValueData;
    let (ty, bytes) = match &value.data {
        RegistryValueData::String(data) => {
            (windows_registry::Type::String, registry_string_bytes(data))
        }
        RegistryValueData::ExpandString(data) => (
            windows_registry::Type::ExpandString,
            registry_string_bytes(data),
        ),
        RegistryValueData::MultiString(data) => (
            windows_registry::Type::MultiString,
            registry_wide_bytes(data),
        ),
        RegistryValueData::U32(data) => (windows_registry::Type::U32, data.to_le_bytes().to_vec()),
        RegistryValueData::U64(data) => (windows_registry::Type::U64, data.to_le_bytes().to_vec()),
        RegistryValueData::Bytes(data) => (windows_registry::Type::Bytes, data.clone()),
        RegistryValueData::Other { kind, data } => {
            (windows_registry::Type::Other(*kind), data.clone())
        }
    };
    key.set_bytes(&value.name, ty, &bytes)
        .map_err(|error| error.to_string())
}

fn registry_string_bytes(value: &str) -> Vec<u8> {
    value
        .encode_utf16()
        .chain(std::iter::once(0))
        .flat_map(|unit| unit.to_le_bytes())
        .collect()
}

fn registry_wide_bytes(values: &[String]) -> Vec<u8> {
    let mut wide = Vec::new();
    for value in values {
        wide.extend(value.encode_utf16());
        wide.push(0);
    }
    wide.push(0);
    wide.iter().flat_map(|unit| unit.to_le_bytes()).collect()
}

#[derive(Debug)]
pub struct ElevatedWorkerLaunch {
    process_handle: windows_sys::Win32::Foundation::HANDLE,
}

// SAFETY: the value owns a process handle. Windows lets any thread of this
// process query and close it, and it is closed exactly once, on drop.
unsafe impl Send for ElevatedWorkerLaunch {}

impl ElevatedWorkerLaunch {
    pub(crate) fn from_handle(process: std::os::windows::io::OwnedHandle) -> Self {
        use std::os::windows::io::IntoRawHandle;
        Self {
            process_handle: process.into_raw_handle().cast(),
        }
    }

    pub fn is_running(&self) -> bool {
        use windows_sys::Win32::Foundation::STILL_ACTIVE;
        use windows_sys::Win32::System::Threading::GetExitCodeProcess;
        let mut exit_code = 0u32;
        // SAFETY: `process_handle` is an owned process handle returned by
        // ShellExecuteExW and remains valid until this value is dropped.
        // `exit_code` is a valid output pointer that outlives the call.
        let ok = unsafe { GetExitCodeProcess(self.process_handle, &mut exit_code) };
        ok != 0 && exit_code == STILL_ACTIVE as u32
    }
}

impl Drop for ElevatedWorkerLaunch {
    fn drop(&mut self) {
        if !self.process_handle.is_null() {
            // SAFETY: this handle was returned by ShellExecuteExW with
            // SEE_MASK_NOCLOSEPROCESS and is closed exactly once here.
            unsafe {
                windows_sys::Win32::Foundation::CloseHandle(self.process_handle);
            }
        }
    }
}

#[derive(Clone, Debug, Eq, PartialEq)]
pub enum ElevatedLaunchError {
    Cancelled,
    Failed(String),
    WorkerMissing(std::path::PathBuf),
}

#[cfg(feature = "test-elevated-launch-override")]
pub const TEST_ELEVATED_LAUNCH_ENV: &str = "WCLEANER_TEST_ELEVATED_LAUNCH";

#[cfg(feature = "test-elevated-launch-override")]
enum TestElevatedLaunchOverride {
    Cancelled,
    Invalid(String),
}

#[cfg(feature = "test-elevated-launch-override")]
fn test_elevated_launch_override() -> Option<TestElevatedLaunchOverride> {
    let value = std::env::var_os(TEST_ELEVATED_LAUNCH_ENV)?;
    if value.as_os_str().is_empty() {
        return None;
    }
    if value.to_string_lossy().eq_ignore_ascii_case("cancelled") {
        return Some(TestElevatedLaunchOverride::Cancelled);
    }
    Some(TestElevatedLaunchOverride::Invalid(format!(
        "unsupported {TEST_ELEVATED_LAUNCH_ENV} value; expected 'cancelled'"
    )))
}

pub fn bundled_elevated_worker_path() -> Result<std::path::PathBuf, String> {
    let current = std::env::current_exe().map_err(|error| error.to_string())?;
    let directory = current
        .parent()
        .ok_or_else(|| "current executable has no parent directory".to_string())?;
    Ok(directory.join("wcleaner-elevated-worker.exe"))
}

/// Starts the helper. Windows asks for admin rights only with
/// `needs_admin`; otherwise the helper gets the rights of this process.
pub fn launch_bundled_elevated_worker(
    secret_path: &std::path::Path,
    needs_admin: bool,
) -> Result<ElevatedWorkerLaunch, ElevatedLaunchError> {
    if needs_admin
        && standby::asks_once()
        && bundled_elevated_worker_path()
            .is_ok_and(|helper| elevation::helper_is_protected(&helper))
    {
        return launch_worker_from_standby(secret_path, true);
    }
    shell_launch_worker(
        &format!("--ipc \"{}\"", secret_path.to_string_lossy()),
        needs_admin,
    )
}

/// `arguments` is one of the helper's own modes. The backup folder is added.
fn shell_launch_worker(
    arguments: &str,
    needs_admin: bool,
) -> Result<ElevatedWorkerLaunch, ElevatedLaunchError> {
    use windows_sys::Win32::Foundation::ERROR_CANCELLED;
    use windows_sys::Win32::UI::Shell::{
        SEE_MASK_NOCLOSEPROCESS, SHELLEXECUTEINFOW, ShellExecuteExW,
    };

    let worker = bundled_elevated_worker_path().map_err(ElevatedLaunchError::Failed)?;
    if !worker.is_file() {
        return Err(ElevatedLaunchError::WorkerMissing(worker));
    }
    let worker_wide = registry_wide(&worker.to_string_lossy());
    let verb_wide = registry_wide(if needs_admin { "runas" } else { "open" });
    let vault_parameter =
        match std::env::var_os("WCLEANER_BACKUP_VAULT").filter(|_| !store_channel()) {
            Some(path) => {
                let path = std::path::PathBuf::from(path);
                wcleaner_backup::validate_backup_vault_path(&path)
                    .map_err(|error| ElevatedLaunchError::Failed(error.to_string()))?;
                format!(" --vault \"{}\"", path.display())
            }
            None => String::new(),
        };
    let parameters = format!("{arguments}{vault_parameter}");
    let parameters_wide = registry_wide(&parameters);
    let directory_wide = registry_wide(
        &worker
            .parent()
            .unwrap_or_else(|| std::path::Path::new(""))
            .to_string_lossy(),
    );
    #[cfg(feature = "test-elevated-launch-override")]
    match test_elevated_launch_override() {
        Some(TestElevatedLaunchOverride::Cancelled) => {
            return Err(ElevatedLaunchError::Cancelled);
        }
        Some(TestElevatedLaunchOverride::Invalid(message)) => {
            return Err(ElevatedLaunchError::Failed(message));
        }
        None => {}
    }
    let mut info = SHELLEXECUTEINFOW {
        cbSize: std::mem::size_of::<SHELLEXECUTEINFOW>() as u32,
        fMask: SEE_MASK_NOCLOSEPROCESS,
        lpVerb: verb_wide.as_ptr(),
        lpFile: worker_wide.as_ptr(),
        lpParameters: parameters_wide.as_ptr(),
        lpDirectory: directory_wide.as_ptr(),
        // The helper has no window of its own.
        nShow: if needs_admin { 1 } else { 0 },
        ..Default::default()
    };
    // SAFETY: `info` is a correctly sized structure. All wide strings are
    // null-terminated and outlive the call. SEE_MASK_NOCLOSEPROCESS makes the
    // returned process handle an owned handle that ElevatedWorkerLaunch closes.
    let ok = unsafe { ShellExecuteExW(&mut info) };
    if ok == 0 {
        // SAFETY: called immediately after ShellExecuteExW failure before any
        // other Windows API can overwrite the thread error state.
        let error = unsafe { windows_sys::Win32::Foundation::GetLastError() };
        if error == ERROR_CANCELLED {
            return Err(ElevatedLaunchError::Cancelled);
        }
        return Err(ElevatedLaunchError::Failed(
            std::io::Error::from_raw_os_error(error as i32).to_string(),
        ));
    }
    Ok(ElevatedWorkerLaunch {
        process_handle: info.hProcess,
    })
}

#[derive(Clone, Debug, Eq, PartialEq)]
pub enum VendorUninstallAction {
    Uninstall,
    RepairOrModify,
    Ambiguous,
}

#[derive(Clone, Debug, Eq, PartialEq)]
pub struct VendorUninstallCommand {
    pub program: String,
    pub arguments: Vec<String>,
    pub action: VendorUninstallAction,
    pub windows_installer: bool,
}

#[derive(Debug, thiserror::Error)]
pub enum VendorCommandError {
    #[error("uninstall command is empty")]
    Empty,
    #[error("Windows command-line parsing failed: {0}")]
    Parse(String),
}

pub fn parse_vendor_uninstall_command(
    command: &str,
) -> Result<VendorUninstallCommand, VendorCommandError> {
    if command.trim().is_empty() {
        return Err(VendorCommandError::Empty);
    }
    let arguments = windows_command_line_to_argv(command)?;
    let program = arguments
        .first()
        .cloned()
        .ok_or(VendorCommandError::Empty)?;
    let arguments = arguments.into_iter().skip(1).collect::<Vec<_>>();
    let executable_name = std::path::Path::new(&program)
        .file_name()
        .map(|name| name.to_string_lossy().to_ascii_lowercase())
        .unwrap_or_else(|| program.to_ascii_lowercase());
    let windows_installer = executable_name == "msiexec.exe" || executable_name == "msiexec";
    let action = if windows_installer {
        let has_uninstall = arguments.iter().any(|argument| {
            let normalized = argument.trim().to_ascii_lowercase();
            normalized.starts_with("/x")
                || normalized.starts_with("-x")
                || normalized == "/uninstall"
        });
        let has_repair_or_modify = arguments.iter().any(|argument| {
            let normalized = argument.trim().to_ascii_lowercase();
            normalized.starts_with("/i")
                || normalized.starts_with("-i")
                || normalized.starts_with("/f")
                || normalized.starts_with("-f")
        });
        if has_repair_or_modify {
            VendorUninstallAction::RepairOrModify
        } else if has_uninstall {
            VendorUninstallAction::Uninstall
        } else {
            VendorUninstallAction::Ambiguous
        }
    } else {
        VendorUninstallAction::Uninstall
    };
    Ok(VendorUninstallCommand {
        program,
        arguments,
        action,
        windows_installer,
    })
}

fn windows_command_line_to_argv(command: &str) -> Result<Vec<String>, VendorCommandError> {
    use windows_sys::Win32::Foundation::LocalFree;
    use windows_sys::Win32::UI::Shell::CommandLineToArgvW;

    let wide = registry_wide(command);
    let mut count = 0i32;
    // SAFETY: `wide` is null-terminated UTF-16 and outlives the call;
    // `count` is a valid output pointer. The returned argv block is copied
    // before being released exactly once with LocalFree below.
    let argv = unsafe { CommandLineToArgvW(wide.as_ptr(), &mut count) };
    if argv.is_null() {
        // SAFETY: called immediately after CommandLineToArgvW failure before
        // another Windows API can overwrite the thread error state.
        let error = unsafe { windows_sys::Win32::Foundation::GetLastError() };
        return Err(VendorCommandError::Parse(
            std::io::Error::from_raw_os_error(error as i32).to_string(),
        ));
    }
    let mut output = Vec::new();
    for index in 0..count.max(0) as isize {
        // SAFETY: `argv` points to `count` valid null-terminated PWSTR entries.
        // The index is bounded by count and each string is only read, then the
        // containing argv allocation remains owned for LocalFree after the loop.
        let value = unsafe {
            let item = *argv.offset(index);
            wide_pointer_to_string(item)
        };
        output.push(value);
    }
    // SAFETY: `argv` was returned by CommandLineToArgvW and is freed exactly once.
    unsafe {
        LocalFree(argv.cast());
    }
    Ok(output)
}

unsafe fn wide_pointer_to_string(value: windows_sys::core::PWSTR) -> String {
    if value.is_null() {
        return String::new();
    }
    let mut length = 0usize;
    // SAFETY: the caller guarantees `value` is a null-terminated UTF-16 string.
    // Walking stops at the terminator and never writes through the pointer.
    unsafe {
        while *value.add(length) != 0 {
            length += 1;
        }
        let slice = std::slice::from_raw_parts(value, length);
        String::from_utf16_lossy(slice)
    }
}

#[derive(Clone, Debug, Eq, PartialEq, serde::Serialize)]
pub struct VendorExecutableBinding {
    pub canonical_path: String,
    pub sha256: String,
    pub signature_status: String,
    pub signer_thumbprint: Option<String>,
    pub volume_serial_number: u32,
    pub file_index_high: u32,
    pub file_index_low: u32,
    pub size_bytes: u64,
}

#[derive(Clone, Debug, Eq, PartialEq, serde::Serialize)]
pub struct VendorUninstallInvocation {
    pub stable_id: String,
    pub display_name: String,
    pub program: String,
    pub arguments: Vec<String>,
    pub windows_installer: bool,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub msi_product_code: Option<String>,
    pub quiet_command: bool,
    pub executable: VendorExecutableBinding,
    /// Taken from the approved plan: the unsigned uninstaller the user chose
    /// to run after a warning. Resolution never sets it.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub approved_unsigned_sha256: Option<String>,
}

impl VendorUninstallInvocation {
    /// The SHA-256 to ask the user about when the uninstaller has no
    /// signature. A changed, revoked or untrusted signature returns `None`,
    /// because the user cannot approve those.
    pub fn unsigned_sha256(&self) -> Option<&str> {
        (self.executable.signature_status == "NotSigned").then_some(self.executable.sha256.as_str())
    }
}

fn normalized_program_path_text(path: &std::path::Path) -> String {
    path.display()
        .to_string()
        .replace('/', "\\")
        .trim_start_matches(r"\\?\")
        .to_ascii_lowercase()
}

fn validate_vendor_program_path(program: &str) -> Result<std::path::PathBuf, String> {
    if program.is_empty() || program.len() > 32_767 {
        return Err("program path is empty or exceeds the Windows path limit".into());
    }
    if program.chars().any(|character| {
        character.is_control() || matches!(character, '"' | '*' | '?' | '<' | '>' | '|')
    }) {
        return Err("program path contains characters that make its identity ambiguous".into());
    }
    if program.trim() != program {
        return Err("program path has leading or trailing whitespace".into());
    }
    let text = program.replace('/', "\\");
    let bytes = text.as_bytes();
    if !text.starts_with(r"\\") && text.starts_with('\\') {
        return Err("program path is root-relative or ambiguous".into());
    }
    if text.starts_with(r"\\") {
        return Err(
            "program path must be a local drive-absolute path, not UNC or a device path".into(),
        );
    }
    if bytes.len() < 3 || !bytes[0].is_ascii_alphabetic() || bytes[1] != b':' || bytes[2] != b'\\' {
        return Err("program path is not absolute".into());
    }
    if text[2..].contains(':') {
        return Err("program path uses an alternate data stream or device suffix".into());
    }
    for part in text[3..].split('\\') {
        if part.is_empty() {
            return Err("program path contains an empty or trailing separator".into());
        }
        if part == "." || part == ".." {
            return Err("program path contains relative or ambiguous components".into());
        }
        if part.ends_with('.') || part.ends_with(' ') {
            return Err("program path contains a component ending in a dot or space".into());
        }
        let stem = part.split('.').next().unwrap_or(part).trim_end();
        let reserved = matches!(
            stem.to_ascii_uppercase().as_str(),
            "CON"
                | "PRN"
                | "AUX"
                | "NUL"
                | "COM1"
                | "COM2"
                | "COM3"
                | "COM4"
                | "COM5"
                | "COM6"
                | "COM7"
                | "COM8"
                | "COM9"
                | "LPT1"
                | "LPT2"
                | "LPT3"
                | "LPT4"
                | "LPT5"
                | "LPT6"
                | "LPT7"
                | "LPT8"
                | "LPT9"
        );
        if reserved {
            return Err("program path uses a reserved device name".into());
        }
    }
    let path = std::path::PathBuf::from(&text);
    if !path.is_absolute() {
        return Err("program path is not absolute".into());
    }
    let metadata = match std::fs::symlink_metadata(&path) {
        Ok(metadata) => metadata,
        Err(error) if error.kind() == std::io::ErrorKind::NotFound => {
            return Err("program path does not exist in the current machine state".into());
        }
        Err(error) => {
            return Err(format!("program path metadata is unavailable: {error}"));
        }
    };
    if metadata_is_reparse_point(&metadata) {
        return Err("program path is a reparse point or link".into());
    }
    if !metadata.is_file() {
        return Err("program path is not a regular file".into());
    }
    // Reject redirected ancestors (junctions, symlinks, mount points) without
    // rejecting a benign 8.3 short-name alias: canonicalize() legitimately
    // expands short components on CI runners, but must not traverse a reparse
    // point on the way to the approved executable.
    for ancestor in path.ancestors().skip(1) {
        if std::fs::symlink_metadata(ancestor)
            .is_ok_and(|metadata| metadata_is_reparse_point(&metadata))
        {
            return Err("program path has a reparse point or link in an ancestor".into());
        }
    }
    let canonical = std::fs::canonicalize(&path)
        .map_err(|error| format!("program path cannot be canonicalized: {error}"))?;
    let canonical_metadata = std::fs::symlink_metadata(&canonical)
        .map_err(|error| format!("canonical program metadata is unavailable: {error}"))?;
    if metadata_is_reparse_point(&canonical_metadata) || !canonical_metadata.is_file() {
        return Err("canonical program path is not a regular file".into());
    }
    Ok(canonical)
}

fn vendor_file_identity(file: &std::fs::File) -> Result<(u32, u32, u32, u64), String> {
    use std::os::windows::io::AsRawHandle;
    use windows::Win32::Foundation::HANDLE;
    use windows::Win32::Storage::FileSystem::{
        BY_HANDLE_FILE_INFORMATION, FILE_ATTRIBUTE_DIRECTORY, FILE_ATTRIBUTE_REPARSE_POINT,
        GetFileInformationByHandle,
    };

    let mut info = BY_HANDLE_FILE_INFORMATION::default();
    // SAFETY: `file` owns a live handle and `info` is valid writable storage
    // for the duration of the call.
    unsafe { GetFileInformationByHandle(HANDLE(file.as_raw_handle()), &mut info) }
        .map_err(|error| format!("program file identity query failed: {error}"))?;
    if info.dwFileAttributes & FILE_ATTRIBUTE_REPARSE_POINT.0 != 0 {
        return Err("program file is a reparse point".into());
    }
    if info.dwFileAttributes & FILE_ATTRIBUTE_DIRECTORY.0 != 0 {
        return Err("program path is not a regular file".into());
    }
    let size_bytes = (u64::from(info.nFileSizeHigh) << 32) | u64::from(info.nFileSizeLow);
    Ok((
        info.dwVolumeSerialNumber,
        info.nFileIndexHigh,
        info.nFileIndexLow,
        size_bytes,
    ))
}

fn sha256_open_file_hex(file: &mut std::fs::File) -> Result<String, String> {
    use sha2::Digest as _;
    use std::io::{Read as _, Seek as _, SeekFrom};

    file.seek(SeekFrom::Start(0))
        .map_err(|error| format!("program file seek failed: {error}"))?;
    let mut hasher = sha2::Sha256::new();
    let mut buffer = [0u8; 64 * 1024];
    loop {
        let read = file
            .read(&mut buffer)
            .map_err(|error| format!("program file read failed: {error}"))?;
        if read == 0 {
            break;
        }
        hasher.update(&buffer[..read]);
    }
    Ok(hasher
        .finalize()
        .iter()
        .map(|byte| format!("{byte:02x}"))
        .collect())
}

/// Validate the executable path and capture its exact identity plus
/// Authenticode evidence. This is safe to call during read-only review so an
/// unsigned or legacy launcher can still be reported with log suggestions;
/// elevated launch sites must additionally call
/// [`validate_vendor_executable_trust`] or
/// [`revalidate_vendor_uninstall_invocation`].
pub fn bind_vendor_executable(program: &str) -> Result<VendorExecutableBinding, String> {
    open_vendor_executable(program).map(|(binding, _)| binding)
}

/// A checked program that nobody can change, replace or move while this is
/// held. Keep it until Windows has started the program.
#[derive(Debug)]
#[must_use = "the program can be swapped as soon as this is dropped"]
pub struct PinnedVendorProgram {
    _file: std::fs::File,
}

fn open_vendor_executable(
    program: &str,
) -> Result<(VendorExecutableBinding, PinnedVendorProgram), String> {
    use std::os::windows::fs::OpenOptionsExt as _;
    use windows::Win32::Storage::FileSystem::FILE_SHARE_READ;

    let canonical = validate_vendor_program_path(program)?;
    let canonical_text = normalized_program_path_text(&canonical);
    let mut options = std::fs::OpenOptions::new();
    options.read(true).share_mode(FILE_SHARE_READ.0);
    let mut file = options
        .open(&canonical)
        .map_err(|error| format!("program file cannot be opened for verification: {error}"))?;
    let identity_before = vendor_file_identity(&file)?;
    let hash_before = sha256_open_file_hex(&mut file)?;
    let signature = authenticode_signature(&canonical).map_err(|error| {
        format!("vendor executable signature policy could not be evaluated: {error}")
    })?;
    let identity_after = vendor_file_identity(&file)?;
    let hash_after = sha256_open_file_hex(&mut file)?;
    if identity_before != identity_after || hash_before != hash_after {
        return Err(
            "vendor executable changed during identity verification; launch refused".into(),
        );
    }
    // Windows can also report "no signature" for a signature it cannot read.
    // Only a program that carries no signature data counts as unsigned.
    let signature_status = if signature.status == "NotSigned"
        && pe_has_signature_data(&mut file).ok().flatten() != Some(false)
    {
        "Invalid".to_string()
    } else {
        signature.status
    };
    let binding = VendorExecutableBinding {
        canonical_path: canonical_text,
        sha256: hash_after,
        signature_status,
        signer_thumbprint: signature.signer_thumbprint,
        volume_serial_number: identity_before.0,
        file_index_high: identity_before.1,
        file_index_low: identity_before.2,
        size_bytes: identity_before.3,
    };
    Ok((binding, PinnedVendorProgram { _file: file }))
}

/// Whether a Windows program carries embedded signature data, valid or not.
/// `None` means the file is not a readable PE image.
fn pe_has_signature_data(
    file: &mut (impl std::io::Read + std::io::Seek),
) -> std::io::Result<Option<bool>> {
    use std::io::SeekFrom;

    let mut dos_header = [0_u8; 64];
    file.seek(SeekFrom::Start(0))?;
    file.read_exact(&mut dos_header)?;
    if &dos_header[..2] != b"MZ" {
        return Ok(None);
    }
    let pe_offset = u32::from_le_bytes([
        dos_header[60],
        dos_header[61],
        dos_header[62],
        dos_header[63],
    ]);
    // PE signature (4), file header (20), then the optional header's magic.
    let mut headers = [0_u8; 26];
    file.seek(SeekFrom::Start(u64::from(pe_offset)))?;
    file.read_exact(&mut headers)?;
    if &headers[..4] != b"PE\0\0" {
        return Ok(None);
    }
    let directories = match u16::from_le_bytes([headers[24], headers[25]]) {
        0x010b => 96_u64,
        0x020b => 112,
        _ => return Ok(None),
    };
    let directories = u64::from(pe_offset) + 24 + directories;
    let mut count = [0_u8; 4];
    file.seek(SeekFrom::Start(directories - 4))?;
    file.read_exact(&mut count)?;
    // Directory 4 is the certificate table.
    if u32::from_le_bytes(count) <= 4 {
        return Ok(Some(false));
    }
    let mut certificate_table = [0_u8; 8];
    file.seek(SeekFrom::Start(directories + 4 * 8))?;
    file.read_exact(&mut certificate_table)?;
    Ok(Some(certificate_table != [0; 8]))
}

/// Elevated launch policy: the exact bound executable must have a valid
/// Authenticode signature and a signer certificate thumbprint. The one
/// exception is a file with no signature at all whose content the user
/// approved after a warning.
pub fn validate_vendor_executable_trust(
    binding: &VendorExecutableBinding,
    approved_unsigned_sha256: Option<&str>,
) -> Result<(), String> {
    if !store_channel()
        && binding.signature_status == "NotSigned"
        && approved_unsigned_sha256 == Some(binding.sha256.as_str())
    {
        return Ok(());
    }
    if !binding.signature_status.eq_ignore_ascii_case("Valid") {
        return Err(format!(
            "elevated vendor executable is not signed by a trusted publisher (Authenticode status {}); unsigned or untrusted vendor launch is refused",
            binding.signature_status
        ));
    }
    if binding
        .signer_thumbprint
        .as_deref()
        .is_none_or(str::is_empty)
    {
        return Err(
            "elevated vendor executable signature has no signer certificate thumbprint".to_string(),
        );
    }
    Ok(())
}

pub fn revalidate_vendor_uninstall_invocation(
    invocation: &VendorUninstallInvocation,
) -> Result<PinnedVendorProgram, String> {
    let (current, pinned) = open_vendor_executable(&invocation.program).map_err(|error| {
        format!("vendor executable failed pre-launch trust revalidation: {error}")
    })?;
    if current != invocation.executable {
        return Err(
            "vendor executable identity changed after resolution; launch refused before spawn"
                .into(),
        );
    }
    validate_vendor_executable_trust(&current, invocation.approved_unsigned_sha256.as_deref())
        .map_err(|error| {
            format!("vendor executable failed pre-launch trust revalidation: {error}")
        })?;
    Ok(pinned)
}

#[derive(Debug, thiserror::Error)]
pub enum VendorUninstallPlanError {
    #[error("install entry is missing or ambiguous in the current inventory")]
    MissingOrAmbiguousInstall,
    #[error("system components are not eligible for vendor uninstall automation")]
    SystemComponent,
    #[error("install entry has no uninstall command")]
    MissingCommand,
    #[error("uninstall command is unsafe or unsupported: {0}")]
    UnsafeCommand(String),
    #[error("uninstall command parse failed: {0}")]
    Parse(#[from] VendorCommandError),
    #[error("forced MSI removal requires a valid MSI product code")]
    MissingOrInvalidProductCode,
    #[error("install entry changed or disappeared after approval: {0}")]
    TargetChanged(String),
}

pub fn windows_installer_executable_path() -> String {
    system_tools_directory()
        .unwrap_or_else(|| std::path::PathBuf::from(r"C:\Windows\System32"))
        .join("msiexec.exe")
        .display()
        .to_string()
}

pub fn validate_vendor_maintenance_command(
    command: &str,
) -> Result<VendorUninstallCommand, String> {
    let parsed = parse_vendor_uninstall_command(command).map_err(|error| error.to_string())?;
    let executable = std::path::Path::new(&parsed.program);
    let file_name = executable
        .file_name()
        .map(|name| name.to_string_lossy().to_ascii_lowercase())
        .unwrap_or_default();
    let blocked_interpreters = [
        "cmd.exe",
        "cmd",
        "powershell.exe",
        "powershell",
        "pwsh.exe",
        "pwsh",
        "wscript.exe",
        "cscript.exe",
        "mshta.exe",
        "rundll32.exe",
        "regsvr32.exe",
    ];
    if blocked_interpreters.contains(&file_name.as_str()) {
        return Err("maintenance command uses a scripting or DLL interpreter".into());
    }
    if !parsed.windows_installer {
        if file_name != "msiexec.exe" && file_name != "msiexec" && !file_name.ends_with(".exe") {
            return Err("maintenance program is not an executable".into());
        }
        validate_vendor_program_path(&parsed.program)?;
    }
    Ok(parsed)
}

pub fn launch_vendor_maintenance_program(
    program: &str,
    arguments: &[String],
) -> Result<u32, String> {
    let file_name = std::path::Path::new(program)
        .file_name()
        .map(|name| name.to_string_lossy().to_ascii_lowercase())
        .unwrap_or_default();
    let executable = if file_name == "msiexec.exe" || file_name == "msiexec" {
        windows_installer_executable_path()
    } else if std::path::Path::new(program).is_absolute() {
        program.to_string()
    } else {
        return Err("maintenance program path is not absolute".into());
    };
    let (binding, _pinned) = open_vendor_executable(&executable).map_err(|error| {
        format!("maintenance program failed pre-launch trust validation: {error}")
    })?;
    validate_vendor_executable_trust(&binding, None).map_err(|error| {
        format!("maintenance program failed pre-launch trust validation: {error}")
    })?;
    let child = std::process::Command::new(&executable)
        .args(arguments)
        .stdin(std::process::Stdio::null())
        .stdout(std::process::Stdio::null())
        .stderr(std::process::Stdio::null())
        .spawn()
        .map_err(|error| format!("failed to launch vendor maintenance program: {error}"))?;
    Ok(child.id())
}

pub fn resolve_vendor_uninstall_invocation(
    entries: &[InstallEntry],
    stable_id: &str,
) -> Result<VendorUninstallInvocation, VendorUninstallPlanError> {
    resolve_vendor_uninstall_invocation_with_mode(entries, stable_id, false)
}

pub fn resolve_vendor_uninstall_invocation_preferring_quiet(
    entries: &[InstallEntry],
    stable_id: &str,
) -> Result<VendorUninstallInvocation, VendorUninstallPlanError> {
    resolve_vendor_uninstall_invocation_with_mode(entries, stable_id, true)
}

fn resolve_vendor_uninstall_invocation_with_mode(
    entries: &[InstallEntry],
    stable_id: &str,
    prefer_quiet: bool,
) -> Result<VendorUninstallInvocation, VendorUninstallPlanError> {
    let mut matches = entries.iter().filter(|entry| entry.stable_id == stable_id);
    let entry = matches
        .next()
        .ok_or(VendorUninstallPlanError::MissingOrAmbiguousInstall)?;
    if matches.next().is_some() {
        return Err(VendorUninstallPlanError::MissingOrAmbiguousInstall);
    }
    if entry.system_component {
        return Err(VendorUninstallPlanError::SystemComponent);
    }
    let (command, quiet_command) = match (&entry.uninstall_command, &entry.quiet_uninstall_command)
    {
        (Some(command), _) if !prefer_quiet => (command.as_str(), false),
        (_, Some(command)) => (command.as_str(), true),
        (Some(command), None) => (command.as_str(), false),
        (None, None) => return Err(VendorUninstallPlanError::MissingCommand),
    };
    let parsed = parse_vendor_uninstall_command(command)?;
    if parsed.action != VendorUninstallAction::Uninstall {
        return Err(VendorUninstallPlanError::UnsafeCommand(
            "command is repair, modify, or ambiguous rather than uninstall".into(),
        ));
    }
    let executable = std::path::Path::new(&parsed.program);
    let file_name = executable
        .file_name()
        .map(|name| name.to_string_lossy().to_ascii_lowercase())
        .unwrap_or_default();
    let blocked_interpreters = [
        "cmd.exe",
        "cmd",
        "powershell.exe",
        "powershell",
        "pwsh.exe",
        "pwsh",
        "wscript.exe",
        "cscript.exe",
        "mshta.exe",
        "rundll32.exe",
        "regsvr32.exe",
    ];
    if blocked_interpreters.contains(&file_name.as_str()) {
        return Err(VendorUninstallPlanError::UnsafeCommand(
            "command uses a scripting or DLL interpreter".into(),
        ));
    }
    if !parsed.windows_installer {
        if file_name != "msiexec.exe" && file_name != "msiexec" && !file_name.ends_with(".exe") {
            return Err(VendorUninstallPlanError::UnsafeCommand(
                "program is not an executable".into(),
            ));
        }
        validate_vendor_program_path(&parsed.program)
            .map_err(VendorUninstallPlanError::UnsafeCommand)?;
    }
    if store_channel() {
        if parsed.windows_installer {
            // Do not forward registration-supplied MSI arguments to an elevated
            // process. Use the enumerated, validated product GUID and fixed flags.
            let mut invocation = resolve_forced_msi_uninstall_invocation(entries, stable_id)?;
            invocation.quiet_command = quiet_command;
            if !quiet_command {
                invocation.arguments.retain(|arg| arg != "/qn");
            }
            return Ok(invocation);
        }
        let machine_registration = entry.account_scope == AccountScope::Machine
            && entry.registry_key.as_deref().is_some_and(|key| {
                matches!(
                    uninstall_registry_key_parts(key),
                    Ok((RegistryRoot::LocalMachine, _))
                )
            });
        if !machine_registration {
            return Err(VendorUninstallPlanError::UnsafeCommand(
                "The Store edition does not elevate uninstall commands from current-user or unverified registrations. Use Windows Settings or the standalone edition.".into(),
            ));
        }
    }
    let program = if parsed.windows_installer {
        windows_installer_executable_path()
    } else {
        parsed.program
    };
    let executable =
        bind_vendor_executable(&program).map_err(VendorUninstallPlanError::UnsafeCommand)?;
    if store_channel() {
        validate_vendor_executable_trust(&executable, None)
            .map_err(VendorUninstallPlanError::UnsafeCommand)?;
    }
    Ok(VendorUninstallInvocation {
        stable_id: entry.stable_id.clone(),
        display_name: entry.display_name.clone(),
        program,
        arguments: parsed.arguments,
        windows_installer: parsed.windows_installer,
        msi_product_code: None,
        quiet_command,
        executable,
        approved_unsigned_sha256: None,
    })
}

fn canonical_msi_product_code(product_id: &str) -> Option<String> {
    let trimmed = product_id.trim();
    let inner = if trimmed.starts_with('{') && trimmed.ends_with('}') {
        &trimmed[1..trimmed.len().saturating_sub(1)]
    } else {
        trimmed
    };
    if inner.len() != 36 {
        return None;
    }
    for (index, character) in inner.chars().enumerate() {
        let valid = match index {
            8 | 13 | 18 | 23 => character == '-',
            _ => character.is_ascii_hexdigit(),
        };
        if !valid {
            return None;
        }
    }
    Some(format!("{{{}}}", inner.to_ascii_uppercase()))
}

pub fn resolve_forced_msi_uninstall_invocation(
    entries: &[InstallEntry],
    stable_id: &str,
) -> Result<VendorUninstallInvocation, VendorUninstallPlanError> {
    let mut matches = entries.iter().filter(|entry| entry.stable_id == stable_id);
    let entry = matches
        .next()
        .ok_or(VendorUninstallPlanError::MissingOrAmbiguousInstall)?;
    if matches.next().is_some() {
        return Err(VendorUninstallPlanError::MissingOrAmbiguousInstall);
    }
    if entry.system_component {
        return Err(VendorUninstallPlanError::SystemComponent);
    }
    if entry.kind != InstallKind::Msi {
        return Err(VendorUninstallPlanError::UnsafeCommand(
            "forced MSI removal applies only to Windows Installer entries".into(),
        ));
    }
    let product_code = entry
        .product_id
        .as_deref()
        .and_then(canonical_msi_product_code)
        .ok_or(VendorUninstallPlanError::MissingOrInvalidProductCode)?;
    let program = windows_installer_executable_path();
    let executable =
        bind_vendor_executable(&program).map_err(VendorUninstallPlanError::UnsafeCommand)?;
    if store_channel() {
        validate_vendor_executable_trust(&executable, None)
            .map_err(VendorUninstallPlanError::UnsafeCommand)?;
    }
    Ok(VendorUninstallInvocation {
        stable_id: entry.stable_id.clone(),
        display_name: entry.display_name.clone(),
        program,
        // Forced removal is the non-interactive recovery path for broken or
        // missing uninstallers. Interactive msiexec can block forever on a
        // modal error dialog (for example when the cached installer is gone),
        // and a surprise reboot must never interrupt a journaled batch.
        arguments: vec![
            format!("/x{product_code}"),
            "/qn".into(),
            "/norestart".into(),
        ],
        windows_installer: true,
        msi_product_code: Some(product_code),
        quiet_command: true,
        executable,
        approved_unsigned_sha256: None,
    })
}

pub fn resolve_revalidated_vendor_uninstall_invocations(
    entries: &[InstallEntry],
    targets: &[(String, String)],
) -> Result<Vec<VendorUninstallInvocation>, VendorUninstallPlanError> {
    resolve_revalidated_vendor_uninstall_invocations_with_mode(entries, targets, false)
}

pub fn resolve_revalidated_vendor_uninstall_invocations_preferring_quiet(
    entries: &[InstallEntry],
    targets: &[(String, String)],
) -> Result<Vec<VendorUninstallInvocation>, VendorUninstallPlanError> {
    resolve_revalidated_vendor_uninstall_invocations_with_mode(entries, targets, true)
}

fn resolve_revalidated_vendor_uninstall_invocations_with_mode(
    entries: &[InstallEntry],
    targets: &[(String, String)],
    prefer_quiet: bool,
) -> Result<Vec<VendorUninstallInvocation>, VendorUninstallPlanError> {
    targets
        .iter()
        .map(|(stable_id, expected_identity_sha256)| {
            let current = entries
                .iter()
                .find(|entry| &entry.stable_id == stable_id)
                .ok_or_else(|| VendorUninstallPlanError::TargetChanged(stable_id.clone()))?;
            if wcleaner_core::install_entry_identity_hash(current) != *expected_identity_sha256 {
                return Err(VendorUninstallPlanError::TargetChanged(stable_id.clone()));
            }
            resolve_vendor_uninstall_invocation_with_mode(entries, stable_id, prefer_quiet)
        })
        .collect()
}

pub fn resolve_revalidated_forced_msi_uninstall_invocations(
    entries: &[InstallEntry],
    targets: &[(String, String)],
) -> Result<Vec<VendorUninstallInvocation>, VendorUninstallPlanError> {
    targets
        .iter()
        .map(|(stable_id, expected_identity_sha256)| {
            let current = entries
                .iter()
                .find(|entry| &entry.stable_id == stable_id)
                .ok_or_else(|| VendorUninstallPlanError::TargetChanged(stable_id.clone()))?;
            if wcleaner_core::install_entry_identity_hash(current) != *expected_identity_sha256 {
                return Err(VendorUninstallPlanError::TargetChanged(stable_id.clone()));
            }
            resolve_forced_msi_uninstall_invocation(entries, stable_id)
        })
        .collect()
}

pub fn revalidate_install_listing_entry(
    entries: &[InstallEntry],
    stable_id: &str,
    expected_identity_sha256: &str,
) -> Result<InstallEntry, String> {
    let current = entries
        .iter()
        .find(|entry| entry.stable_id == stable_id)
        .ok_or_else(|| format!("install entry {stable_id} disappeared before mutation"))?;
    if wcleaner_core::install_entry_identity_hash(current) != expected_identity_sha256 {
        return Err(format!(
            "install entry {stable_id} identity changed since approval; mutation refused"
        ));
    }
    if current.system_component {
        return Err(format!(
            "install entry {stable_id} is a system component; listing maintenance is refused"
        ));
    }
    Ok(current.clone())
}

pub fn browser_privacy_category_relative_path(
    browser: &wcleaner_browser::BrowserKind,
    category: &str,
) -> Result<&'static str, String> {
    match browser {
        wcleaner_browser::BrowserKind::Chrome
        | wcleaner_browser::BrowserKind::Edge
        | wcleaner_browser::BrowserKind::Opera => match category {
            "history" => Ok("History"),
            "cookies" => Ok(r"Network\Cookies"),
            "cache" => Ok("Cache"),
            "code-cache" => Ok("Code Cache"),
            "local-storage" => Ok("Local Storage"),
            "session-storage" => Ok("Session Storage"),
            _ => Err(format!("unsupported Chromium privacy category: {category}")),
        },
        wcleaner_browser::BrowserKind::Firefox => match category {
            "history" => Ok("places.sqlite"),
            "cookies" => Ok("cookies.sqlite"),
            "cache" => Ok("cache2"),
            _ => Err(format!("unsupported Firefox privacy category: {category}")),
        },
        wcleaner_browser::BrowserKind::InternetExplorer => {
            Err("Internet Explorer privacy cleanup is not implemented".into())
        }
    }
}

pub fn browser_privacy_category_path(
    profile: &wcleaner_browser::BrowserProfileRoot,
    category: &str,
) -> Result<std::path::PathBuf, String> {
    let relative = browser_privacy_category_relative_path(&profile.browser, category)?;
    let uses_cache_root = match profile.browser {
        wcleaner_browser::BrowserKind::Opera => matches!(category, "cache" | "code-cache"),
        wcleaner_browser::BrowserKind::Firefox => category == "cache",
        _ => false,
    };
    let base = if uses_cache_root {
        profile.cache_root.as_ref().ok_or_else(|| {
            format!(
                "{:?} cache location is unavailable because LOCALAPPDATA is unset",
                profile.browser
            )
        })?
    } else {
        &profile.root
    };
    Ok(base.join(relative))
}

fn sqlite_sidecar_path(path: &std::path::Path, suffix: &str) -> std::path::PathBuf {
    let mut sidecar = path.as_os_str().to_os_string();
    sidecar.push(suffix);
    std::path::PathBuf::from(sidecar)
}

fn sqlite_wal_sidecar_path(path: &std::path::Path) -> std::path::PathBuf {
    sqlite_sidecar_path(path, "-wal")
}

fn sqlite_wal_sidecar_requires_refusal(path: &std::path::Path) -> Result<bool, String> {
    let sidecar = sqlite_wal_sidecar_path(path);
    match std::fs::symlink_metadata(&sidecar) {
        Ok(metadata) => Ok(!metadata.is_file() || metadata.len() > 0),
        Err(error) if error.kind() == std::io::ErrorKind::NotFound => Ok(false),
        Err(error) => Err(format!("{} metadata failed: {error}", sidecar.display())),
    }
}

pub fn browser_privacy_category_cleanup_targets(
    profile: &wcleaner_browser::BrowserProfileRoot,
    category: &str,
    category_path: &std::path::Path,
) -> Result<Vec<wcleaner_core::CleanupTarget>, String> {
    let firefox_history =
        profile.browser == wcleaner_browser::BrowserKind::Firefox && category == "history";
    if firefox_history {
        let metadata = std::fs::symlink_metadata(category_path)
            .map_err(|error| format!("places.sqlite metadata failed: {error}"))?;
        if !metadata.is_file() || metadata.file_type().is_symlink() {
            return Err(
                "Firefox places.sqlite is not a direct database file; row-level cleanup refused"
                    .into(),
            );
        }
    }
    if firefox_history && sqlite_wal_sidecar_requires_refusal(category_path)? {
        return Err(
            "Firefox places.sqlite has an uncheckpointed or ambiguous WAL sidecar; open and close Firefox cleanly, then rescan before row-level cleanup"
                .into(),
        );
    }
    let mut targets = cleanup_targets_for_path(category_path)?;
    if !firefox_history && category_path.is_file() {
        for suffix in ["-wal", "-shm", "-journal"] {
            let sidecar = sqlite_sidecar_path(category_path, suffix);
            if !sidecar.exists() {
                continue;
            }
            let metadata = std::fs::symlink_metadata(&sidecar)
                .map_err(|error| format!("{} metadata failed: {error}", sidecar.display()))?;
            if !metadata.is_file() || metadata.file_type().is_symlink() {
                return Err(format!(
                    "{} is not a direct SQLite sidecar file; cleanup refused",
                    sidecar.display()
                ));
            }
            targets.push(wcleaner_core::CleanupTarget::File {
                path: sidecar.display().to_string(),
            });
        }
    }
    if firefox_history {
        let favicons_path = profile.root.join("favicons.sqlite");
        if favicons_path.exists() {
            let metadata = std::fs::symlink_metadata(&favicons_path)
                .map_err(|error| format!("favicons.sqlite metadata failed: {error}"))?;
            if !metadata.is_file() || metadata.file_type().is_symlink() {
                return Err(
                    "Firefox favicons.sqlite is not a direct database file; row-level cleanup refused"
                        .into(),
                );
            }
            if sqlite_wal_sidecar_requires_refusal(&favicons_path)? {
                return Err(
                    "Firefox favicons.sqlite has an uncheckpointed or ambiguous WAL sidecar; open and close Firefox cleanly, then rescan before row-level cleanup"
                        .into(),
                );
            }
            targets.push(wcleaner_core::CleanupTarget::File {
                path: favicons_path.display().to_string(),
            });
        }
    }
    Ok(targets)
}

#[derive(Clone, Debug)]
pub struct BrowserPrivacyTarget {
    pub profile: wcleaner_browser::BrowserProfileRoot,
    pub category_path: std::path::PathBuf,
}

pub fn resolve_browser_privacy_target(
    browser_name: &str,
    profile_id: &str,
    expected_profile_root: &str,
    category: &str,
) -> Result<BrowserPrivacyTarget, String> {
    let roots = browser_profile_roots_for_current_user();
    let matches = roots
        .into_iter()
        .filter(|root| {
            format!("{:?}", root.browser).eq_ignore_ascii_case(browser_name)
                && root.profile_id == profile_id
        })
        .collect::<Vec<_>>();
    if matches.len() != 1 {
        return Err(format!(
            "browser/profile must resolve to exactly one profile, found {}",
            matches.len()
        ));
    }
    let profile = matches.into_iter().next().unwrap_or_else(|| unreachable!());
    if wcleaner_core::normalize_path(&profile.root.to_string_lossy())
        != wcleaner_core::normalize_path(expected_profile_root)
    {
        return Err("browser profile root changed since approval; mutation refused".into());
    }
    let category_path = browser_privacy_category_path(&profile, category)?;
    Ok(BrowserPrivacyTarget {
        category_path,
        profile,
    })
}

pub fn cleanup_targets_for_path(
    path: &std::path::Path,
) -> Result<Vec<wcleaner_core::CleanupTarget>, String> {
    let metadata = std::fs::symlink_metadata(path).map_err(|error| error.to_string())?;
    if metadata.is_file() || metadata.file_type().is_symlink() {
        return Ok(vec![wcleaner_core::CleanupTarget::File {
            path: path.display().to_string(),
        }]);
    }
    if !metadata.is_dir() {
        return Err(format!(
            "cleanup target is neither a file nor directory: {}",
            path.display()
        ));
    }
    let mut targets = Vec::new();
    for child in std::fs::read_dir(path).map_err(|error| error.to_string())? {
        let child = child.map_err(|error| error.to_string())?;
        let child_path = child.path();
        let file_type = child.file_type().map_err(|error| error.to_string())?;
        if file_type.is_dir() && !file_type.is_symlink() {
            targets.push(wcleaner_core::CleanupTarget::Directory {
                path: child_path.display().to_string(),
            });
        } else {
            targets.push(wcleaner_core::CleanupTarget::File {
                path: child_path.display().to_string(),
            });
        }
    }
    Ok(targets)
}

pub fn browser_profile_roots_for_current_user() -> Vec<wcleaner_browser::BrowserProfileRoot> {
    let local_app_data = std::env::var_os("LOCALAPPDATA").map(std::path::PathBuf::from);
    let roaming_app_data = std::env::var_os("APPDATA").map(std::path::PathBuf::from);
    wcleaner_browser::discover_browser_profile_roots(
        local_app_data.as_deref(),
        roaming_app_data.as_deref(),
    )
}

pub struct WindowsInternetExplorerRegistryProvider;

fn open_internet_explorer_registry_key(
    hive: wcleaner_browser::InternetExplorerRegistryHive,
    view: wcleaner_browser::InternetExplorerRegistryView,
    key_path: &str,
) -> Result<Option<Key>, String> {
    let registry_view = match view {
        wcleaner_browser::InternetExplorerRegistryView::X64 => RegistryView::X64,
        wcleaner_browser::InternetExplorerRegistryView::X86 => RegistryView::X86,
    };
    let root = match hive {
        wcleaner_browser::InternetExplorerRegistryHive::CurrentUser => "HKCU",
        wcleaner_browser::InternetExplorerRegistryHive::LocalMachine => "HKLM",
    };
    let full_path = format!(r"{root}\{key_path}");
    match open_registry_path_raw(&registry_view, &full_path, false) {
        Ok(key) => Ok(Some(key)),
        Err(error) if registry_error_is_not_found(&error) => Ok(None),
        Err(error) => Err(error.to_string()),
    }
}

impl wcleaner_browser::InternetExplorerRegistryProvider
    for WindowsInternetExplorerRegistryProvider
{
    fn subkeys(
        &self,
        hive: wcleaner_browser::InternetExplorerRegistryHive,
        view: wcleaner_browser::InternetExplorerRegistryView,
        key_path: &str,
    ) -> Result<Vec<String>, String> {
        let Some(key) = open_internet_explorer_registry_key(hive, view, key_path)? else {
            return Ok(Vec::new());
        };
        key.keys()
            .map(|keys| keys.collect())
            .map_err(|error| error.to_string())
    }

    fn values(
        &self,
        hive: wcleaner_browser::InternetExplorerRegistryHive,
        view: wcleaner_browser::InternetExplorerRegistryView,
        key_path: &str,
    ) -> Result<Vec<(String, String)>, String> {
        let Some(key) = open_internet_explorer_registry_key(hive, view, key_path)? else {
            return Ok(Vec::new());
        };
        let values = key.values().map_err(|error| error.to_string())?;
        Ok(values
            .map(|(name, value)| {
                let text = String::try_from(value.clone()).unwrap_or_else(|_| {
                    value
                        .as_ref()
                        .iter()
                        .map(|byte| format!("{byte:02x}"))
                        .collect::<String>()
                });
                (name, text)
            })
            .collect())
    }

    fn string_value(
        &self,
        hive: wcleaner_browser::InternetExplorerRegistryHive,
        view: wcleaner_browser::InternetExplorerRegistryView,
        key_path: &str,
        value_name: &str,
    ) -> Result<Option<String>, String> {
        let Some(key) = open_internet_explorer_registry_key(hive, view, key_path)? else {
            return Ok(None);
        };
        match key.get_string(value_name) {
            Ok(value) => Ok(Some(value)),
            Err(error) if registry_error_is_not_found(&error) => Ok(None),
            Err(error) => Err(error.to_string()),
        }
    }

    fn dword_value(
        &self,
        hive: wcleaner_browser::InternetExplorerRegistryHive,
        view: wcleaner_browser::InternetExplorerRegistryView,
        key_path: &str,
        value_name: &str,
    ) -> Result<Option<u32>, String> {
        let Some(key) = open_internet_explorer_registry_key(hive, view, key_path)? else {
            return Ok(None);
        };
        match key.get_u32(value_name) {
            Ok(value) => Ok(Some(value)),
            Err(error) if registry_error_is_not_found(&error) => Ok(None),
            Err(error) => Err(error.to_string()),
        }
    }
}

pub fn inventory_internet_explorer_addons_for_current_user()
-> wcleaner_browser::BrowserInventoryReport {
    wcleaner_browser::inventory_internet_explorer_addons(&WindowsInternetExplorerRegistryProvider)
}

pub fn browser_inventory_for_roots(
    roots: &[wcleaner_browser::BrowserProfileRoot],
) -> wcleaner_browser::BrowserInventoryReport {
    let mut report = wcleaner_browser::inventory_browser_profiles(roots);
    report.merge(inventory_internet_explorer_addons_for_current_user());
    report
}

pub fn browser_inventory_for_current_user() -> wcleaner_browser::BrowserInventoryReport {
    let roots = browser_profile_roots_for_current_user();
    browser_inventory_for_roots(&roots)
}

pub const IPC_MAX_FRAME_BYTES: usize = 8 * 1024 * 1024;
pub const IPC_HANDSHAKE_TIMEOUT: std::time::Duration = std::time::Duration::from_secs(15);
pub const IPC_WRITE_TIMEOUT: std::time::Duration = std::time::Duration::from_secs(60);
pub const IPC_RESPONSE_TIMEOUT: std::time::Duration = std::time::Duration::from_secs(35 * 60);
/// Backstop for operations whose duration depends on volume size, data size,
/// or an interactive installer. A worker that exits or crashes closes the
/// socket and is still reported immediately, so this only bounds a worker that
/// is alive but never answers.
pub const IPC_LONG_RUNNING_RESPONSE_TIMEOUT: std::time::Duration =
    std::time::Duration::from_secs(7 * 24 * 60 * 60);

/// How long the client waits for the worker's answer to one operation.
/// Reporting a still-running operation as failed is worse than waiting, so
/// every operation without its own worker-side time limit gets the long bound.
pub fn ipc_response_timeout(operation: &wcleaner_core::PrivilegedOperation) -> std::time::Duration {
    use wcleaner_core::PrivilegedOperation as Operation;
    match operation {
        Operation::WipeFreeSpace { .. }
        | Operation::SecurelyDeletePath { .. }
        | Operation::RunMonitoredInstallerCapture { .. }
        | Operation::ApplyReviewedLeftover { .. }
        | Operation::DeleteApprovedTargets { .. }
        | Operation::QuarantineFile { .. }
        | Operation::DeleteJunkFile { .. }
        | Operation::RestoreQuarantinedFile { .. }
        | Operation::CleanBrowserProfileCategory { .. }
        | Operation::BackupRegistryHives { .. }
        | Operation::RehearseRegistryHiveRecovery { .. } => IPC_LONG_RUNNING_RESPONSE_TIMEOUT,
        _ => IPC_RESPONSE_TIMEOUT,
    }
}

#[derive(Debug)]
pub enum ElevatedIpcFrameError {
    Io(std::io::Error),
    Oversized(usize),
    Truncated,
    DeadlineExceeded,
    Malformed(String),
}

impl std::fmt::Display for ElevatedIpcFrameError {
    fn fmt(&self, formatter: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            Self::Io(error) => write!(formatter, "IPC I/O failed: {error}"),
            Self::Oversized(limit) => {
                write!(formatter, "IPC frame exceeded the {limit} byte limit")
            }
            Self::Truncated => write!(formatter, "IPC frame ended without a complete line"),
            Self::DeadlineExceeded => write!(formatter, "IPC frame deadline exceeded"),
            Self::Malformed(detail) => write!(formatter, "malformed IPC frame: {detail}"),
        }
    }
}

impl std::error::Error for ElevatedIpcFrameError {}

fn ipc_remaining(
    deadline: std::time::Instant,
) -> Result<std::time::Duration, ElevatedIpcFrameError> {
    deadline
        .checked_duration_since(std::time::Instant::now())
        .filter(|remaining| !remaining.is_zero())
        .ok_or(ElevatedIpcFrameError::DeadlineExceeded)
}

pub fn read_bounded_ipc_line(
    reader: &mut std::io::BufReader<std::net::TcpStream>,
    max_bytes: usize,
    deadline: std::time::Instant,
) -> Result<Option<String>, ElevatedIpcFrameError> {
    use std::io::BufRead as _;

    let mut bytes = Vec::new();
    loop {
        let remaining = ipc_remaining(deadline)?;
        reader
            .get_ref()
            .set_read_timeout(Some(remaining))
            .map_err(ElevatedIpcFrameError::Io)?;
        let available = match reader.fill_buf() {
            Ok(available) => available,
            Err(error)
                if matches!(
                    error.kind(),
                    std::io::ErrorKind::WouldBlock | std::io::ErrorKind::TimedOut
                ) =>
            {
                if std::time::Instant::now() >= deadline {
                    return Err(ElevatedIpcFrameError::DeadlineExceeded);
                }
                continue;
            }
            Err(error) => return Err(ElevatedIpcFrameError::Io(error)),
        };
        if available.is_empty() {
            if bytes.is_empty() {
                return Ok(None);
            }
            return Err(ElevatedIpcFrameError::Truncated);
        }
        let newline = available.iter().position(|byte| *byte == b'\n');
        match newline {
            Some(position) => {
                if bytes.len() + position > max_bytes {
                    return Err(ElevatedIpcFrameError::Oversized(max_bytes));
                }
                let content_end = if position > 0 && available[position - 1] == b'\r' {
                    position - 1
                } else {
                    position
                };
                bytes.extend_from_slice(&available[..content_end]);
                reader.consume(position + 1);
                let line = String::from_utf8(bytes).map_err(|_| {
                    ElevatedIpcFrameError::Malformed("IPC line is not valid UTF-8".into())
                })?;
                return Ok(Some(line));
            }
            None => {
                let chunk_len = available.len();
                if bytes.len() + chunk_len > max_bytes {
                    return Err(ElevatedIpcFrameError::Oversized(max_bytes));
                }
                bytes.extend_from_slice(&available[..chunk_len]);
                reader.consume(chunk_len);
            }
        }
    }
}

pub fn write_bounded_ipc_line(
    writer: &mut std::net::TcpStream,
    line: &str,
    max_bytes: usize,
    deadline: std::time::Instant,
) -> Result<(), ElevatedIpcFrameError> {
    use std::io::Write as _;

    if line.len() > max_bytes {
        return Err(ElevatedIpcFrameError::Oversized(max_bytes));
    }
    let mut payload = Vec::with_capacity(line.len().saturating_add(1));
    payload.extend_from_slice(line.as_bytes());
    payload.push(b'\n');
    let mut written = 0;
    while written < payload.len() {
        let remaining = ipc_remaining(deadline)?;
        writer
            .set_write_timeout(Some(remaining))
            .map_err(ElevatedIpcFrameError::Io)?;
        match writer.write(&payload[written..]) {
            Ok(0) => {
                return Err(ElevatedIpcFrameError::Io(std::io::Error::new(
                    std::io::ErrorKind::WriteZero,
                    "IPC write made no progress",
                )));
            }
            Ok(count) => written += count,
            Err(error) if error.kind() == std::io::ErrorKind::Interrupted => {}
            Err(error)
                if matches!(
                    error.kind(),
                    std::io::ErrorKind::WouldBlock | std::io::ErrorKind::TimedOut
                ) =>
            {
                if std::time::Instant::now() >= deadline {
                    return Err(ElevatedIpcFrameError::DeadlineExceeded);
                }
            }
            Err(error) => return Err(ElevatedIpcFrameError::Io(error)),
        }
    }
    loop {
        let remaining = ipc_remaining(deadline)?;
        writer
            .set_write_timeout(Some(remaining))
            .map_err(ElevatedIpcFrameError::Io)?;
        match writer.flush() {
            Ok(()) => return Ok(()),
            Err(error) if error.kind() == std::io::ErrorKind::Interrupted => {}
            Err(error)
                if matches!(
                    error.kind(),
                    std::io::ErrorKind::WouldBlock | std::io::ErrorKind::TimedOut
                ) =>
            {
                if std::time::Instant::now() >= deadline {
                    return Err(ElevatedIpcFrameError::DeadlineExceeded);
                }
            }
            Err(error) => return Err(ElevatedIpcFrameError::Io(error)),
        }
    }
}

#[derive(Debug, thiserror::Error)]
pub enum ElevatedIpcError {
    #[error("failed to generate IPC secret: {0}")]
    Crypto(String),
    #[error("IPC I/O failed: {0}")]
    Io(String),
    #[error("elevated worker launch failed: {0:?}")]
    Launch(ElevatedLaunchError),
    #[error("elevated worker IPC session was rejected: {0}")]
    Rejected(String),
    #[error("timed out waiting for elevated worker IPC")]
    Timeout,
    #[error("elevated worker operation outcome is unknown: {0}")]
    UnknownOutcome(String),
    #[error(
        "elevated worker session closed after an earlier operation with an unknown outcome; this request was not sent"
    )]
    SessionClosed,
}

pub struct ElevatedIpcSession {
    reader: std::io::BufReader<std::net::TcpStream>,
    writer: std::net::TcpStream,
    secret_path: std::path::PathBuf,
    operation_id: String,
    worker: ElevatedWorkerLaunch,
    /// Replaces the per-operation limit in tests.
    response_timeout_override: Option<std::time::Duration>,
    plan_bound: bool,
    /// Set once an exchange ends without a usable answer. A late reply could
    /// otherwise be read as the answer to the next request.
    closed: bool,
}

impl ElevatedIpcSession {
    pub fn operation_id(&self) -> &str {
        &self.operation_id
    }

    pub fn worker_is_running(&self) -> bool {
        self.worker.is_running()
    }

    pub fn send_request(
        &mut self,
        request: &wcleaner_core::PrivilegedRequest,
    ) -> Result<serde_json::Value, ElevatedIpcError> {
        if self.closed {
            return Err(ElevatedIpcError::SessionClosed);
        }
        let result = self.exchange(request);
        if matches!(result, Err(ElevatedIpcError::UnknownOutcome(_))) {
            // The worker finishes the operation it already started, then fails
            // to answer on the closed socket and exits.
            self.closed = true;
            let _ = self.writer.shutdown(std::net::Shutdown::Both);
        }
        result
    }

    fn exchange(
        &mut self,
        request: &wcleaner_core::PrivilegedRequest,
    ) -> Result<serde_json::Value, ElevatedIpcError> {
        let line = if self.plan_bound {
            // The first validated request binds one immutable plan and approval
            // to this authenticated worker session. Later requests carry only
            // the typed operation and execution clock, avoiding O(items x plan)
            // serialization while retaining per-item worker validation.
            let mut value = serde_json::to_value(request).map_err(|error| {
                ElevatedIpcError::Io(format!("failed to encode typed request: {error}"))
            })?;
            if let Some(object) = value.as_object_mut() {
                object.remove("plan");
                object.remove("approval");
            }
            serde_json::to_string(&value).map_err(|error| {
                ElevatedIpcError::Io(format!("failed to encode bound request: {error}"))
            })?
        } else {
            serde_json::to_string(request).map_err(|error| {
                ElevatedIpcError::Io(format!("failed to encode typed request: {error}"))
            })?
        };
        if line.len() > IPC_MAX_FRAME_BYTES {
            return Err(ElevatedIpcError::Io(format!(
                "typed request exceeds the {IPC_MAX_FRAME_BYTES} byte IPC frame limit; request was not sent"
            )));
        }
        let write_deadline = std::time::Instant::now() + IPC_WRITE_TIMEOUT;
        write_bounded_ipc_line(
            &mut self.writer,
            &line,
            IPC_MAX_FRAME_BYTES,
            write_deadline,
        )
        .map_err(|error| {
            ElevatedIpcError::UnknownOutcome(format!(
                "failed to deliver request to elevated worker ({error}); operation outcome is unknown"
            ))
        })?;
        let read_deadline = std::time::Instant::now()
            + self
                .response_timeout_override
                .unwrap_or_else(|| ipc_response_timeout(&request.operation));
        let response =
            match read_bounded_ipc_line(&mut self.reader, IPC_MAX_FRAME_BYTES, read_deadline) {
                Ok(Some(response)) => response,
                Ok(None) => {
                    return Err(ElevatedIpcError::UnknownOutcome(
                        "elevated worker closed IPC without a response".into(),
                    ));
                }
                Err(ElevatedIpcFrameError::DeadlineExceeded) => {
                    return Err(ElevatedIpcError::UnknownOutcome(
                        "timed out waiting for the elevated worker response".into(),
                    ));
                }
                Err(error) => {
                    return Err(ElevatedIpcError::UnknownOutcome(format!(
                        "elevated worker response was incomplete or invalid ({error})"
                    )));
                }
            };
        let parsed: serde_json::Value = serde_json::from_str(&response).map_err(|error| {
            ElevatedIpcError::UnknownOutcome(format!("invalid worker response: {error}"))
        })?;
        if !self.plan_bound
            && parsed.get("status").and_then(serde_json::Value::as_str) != Some("rejected")
        {
            self.plan_bound = true;
        }
        Ok(parsed)
    }
}

impl Drop for ElevatedIpcSession {
    fn drop(&mut self) {
        let _ = self.writer.shutdown(std::net::Shutdown::Both);
        let _ = std::fs::remove_file(&self.secret_path);
    }
}

pub fn launch_authenticated_worker_session(
    plan: &wcleaner_core::OperationPlan,
) -> Result<ElevatedIpcSession, ElevatedIpcError> {
    if plan.id.is_empty() {
        return Err(ElevatedIpcError::Rejected(
            "operation id must not be empty".into(),
        ));
    }
    let requesting_user_sid = current_user_sid().ok_or_else(|| {
        ElevatedIpcError::Rejected("current user SID unavailable before worker launch".into())
    })?;
    if requesting_user_sid != plan.requested_by_sid {
        return Err(ElevatedIpcError::Rejected(
            "operation requester does not match the current user; worker launch refused".into(),
        ));
    }
    validate_store_plan(plan).map_err(ElevatedIpcError::Rejected)?;
    let plan_fingerprint = plan.fingerprint();
    let secret = ipc_random_hex(32)?;
    let unique = ipc_random_hex(8)?;
    let secret_path = std::env::temp_dir().join(format!("wcleaner-ipc-{unique}.secret"));
    std::fs::File::create_new(&secret_path)
        .and_then(|mut file| std::io::Write::write_all(&mut file, format!("{secret}\n").as_bytes()))
        .map_err(|error| ElevatedIpcError::Io(error.to_string()))?;

    let result = (|| {
        let worker = launch_bundled_elevated_worker(&secret_path, plan_needs_admin(plan))
            .map_err(ElevatedIpcError::Launch)?;

        let deadline = std::time::Instant::now() + std::time::Duration::from_secs(10);
        let port = loop {
            if let Ok(contents) = std::fs::read_to_string(&secret_path)
                && let Some(port) = contents
                    .lines()
                    .nth(1)
                    .and_then(|line| line.parse::<u16>().ok())
            {
                break port;
            }
            if std::time::Instant::now() >= deadline || !worker.is_running() {
                return Err(ElevatedIpcError::Timeout);
            }
            std::thread::sleep(std::time::Duration::from_millis(25));
        };

        let mut writer = std::net::TcpStream::connect_timeout(
            &std::net::SocketAddr::from(([127, 0, 0, 1], port)),
            std::time::Duration::from_secs(5),
        )
        .map_err(|error| ElevatedIpcError::Io(error.to_string()))?;
        let reader_stream = writer
            .try_clone()
            .map_err(|error| ElevatedIpcError::Io(error.to_string()))?;
        let mut reader = std::io::BufReader::new(reader_stream);
        let hello = wcleaner_core::PrivilegedSessionHello {
            protocol_version: wcleaner_core::PRIVILEGED_IPC_PROTOCOL_VERSION,
            operation_id: plan.id.clone(),
            plan_fingerprint,
            requesting_user_sid,
            session_secret: secret,
        };
        let hello = serde_json::to_string(&hello)
            .map_err(|error| ElevatedIpcError::Io(error.to_string()))?;
        let hello_deadline = std::time::Instant::now() + IPC_HANDSHAKE_TIMEOUT;
        write_bounded_ipc_line(&mut writer, &hello, IPC_MAX_FRAME_BYTES, hello_deadline).map_err(
            |error| match error {
                ElevatedIpcFrameError::DeadlineExceeded => ElevatedIpcError::Timeout,
                other => ElevatedIpcError::Io(other.to_string()),
            },
        )?;
        let ready_deadline = std::time::Instant::now() + IPC_HANDSHAKE_TIMEOUT;
        let response = match read_bounded_ipc_line(&mut reader, IPC_MAX_FRAME_BYTES, ready_deadline)
        {
            Ok(Some(response)) => response,
            Ok(None) => {
                return Err(ElevatedIpcError::Io(
                    "elevated worker closed IPC before the session handshake completed".into(),
                ));
            }
            Err(ElevatedIpcFrameError::DeadlineExceeded) => return Err(ElevatedIpcError::Timeout),
            Err(error) => {
                return Err(ElevatedIpcError::Io(format!(
                    "elevated worker handshake response was invalid: {error}"
                )));
            }
        };
        let response_json: serde_json::Value = serde_json::from_str(&response)
            .map_err(|error| ElevatedIpcError::Io(error.to_string()))?;
        if response_json.get("status").and_then(|value| value.as_str()) != Some("ready") {
            let detail = response_json
                .get("detail")
                .and_then(|value| value.as_str())
                .unwrap_or("worker rejected IPC session")
                .to_string();
            return Err(ElevatedIpcError::Rejected(detail));
        }
        Ok(ElevatedIpcSession {
            reader,
            writer,
            secret_path: secret_path.clone(),
            operation_id: plan.id.clone(),
            worker,
            response_timeout_override: None,
            plan_bound: false,
            closed: false,
        })
    })();
    if result.is_err() {
        let _ = std::fs::remove_file(&secret_path);
    }
    result
}

fn ipc_random_hex(byte_count: usize) -> Result<String, ElevatedIpcError> {
    use windows_sys::Win32::Security::Cryptography::{
        BCRYPT_USE_SYSTEM_PREFERRED_RNG, BCryptGenRandom,
    };
    let mut bytes = vec![0u8; byte_count];
    // SAFETY: `bytes` is a valid writable buffer for exactly its length. A
    // null algorithm handle with BCRYPT_USE_SYSTEM_PREFERRED_RNG selects the
    // system-preferred random number generator.
    let status = unsafe {
        BCryptGenRandom(
            std::ptr::null_mut(),
            bytes.as_mut_ptr(),
            bytes.len() as u32,
            BCRYPT_USE_SYSTEM_PREFERRED_RNG,
        )
    };
    if status != 0 {
        return Err(ElevatedIpcError::Crypto(format!(
            "BCryptGenRandom status {status}"
        )));
    }
    Ok(bytes.iter().map(|byte| format!("{byte:02x}")).collect())
}

#[derive(Clone, Debug, Eq, PartialEq, serde::Serialize)]
pub struct StartupEntry {
    pub id: String,
    pub name: String,
    pub command: String,
    pub source: String,
    pub account_scope: String,
    pub registry_view: Option<RegistryView>,
    pub enabled: bool,
    pub enabled_detail: String,
    pub publisher: Option<String>,
}

pub fn enumerate_startup_entries() -> Vec<StartupEntry> {
    let mut entries = Vec::new();
    for (view, scope, suffix) in [
        (
            RegistryView::X64,
            "machine",
            r"Software\Microsoft\Windows\CurrentVersion\Run",
        ),
        (
            RegistryView::X64,
            "machine",
            r"Software\Microsoft\Windows\CurrentVersion\RunOnce",
        ),
        (
            RegistryView::X86,
            "machine",
            r"Software\Microsoft\Windows\CurrentVersion\Run",
        ),
        (
            RegistryView::X86,
            "machine",
            r"Software\Microsoft\Windows\CurrentVersion\RunOnce",
        ),
        (
            RegistryView::X64,
            "current-user",
            r"Software\Microsoft\Windows\CurrentVersion\Run",
        ),
        (
            RegistryView::X64,
            "current-user",
            r"Software\Microsoft\Windows\CurrentVersion\RunOnce",
        ),
    ] {
        let root = if scope == "machine" { "HKLM" } else { "HKCU" };
        let key_path = format!(r"{root}\{suffix}");
        let Ok(key) = open_registry_path(&view, &key_path) else {
            continue;
        };
        let Ok(values) = key.values() else {
            continue;
        };
        let approved_states = startup_approved_table(&view, root, suffix);
        for (name, value) in values {
            let command = String::try_from(value).unwrap_or_default();
            if name.is_empty() || command.is_empty() {
                continue;
            }
            let (enabled, enabled_detail) = startup_approved_state(&approved_states, &name);
            entries.push(StartupEntry {
                id: stable_hex_digest(format!("startup|{key_path}|{view:?}|{name}").as_bytes()),
                name,
                command,
                source: key_path.clone(),
                account_scope: scope.into(),
                registry_view: Some(view.clone()),
                enabled,
                enabled_detail,
                publisher: None,
            });
        }
    }
    for (variable, scope) in [("APPDATA", "current-user"), ("PROGRAMDATA", "machine")] {
        let Some(base) = std::env::var_os(variable) else {
            continue;
        };
        let startup = std::path::PathBuf::from(base)
            .join("Microsoft")
            .join("Windows")
            .join("Start Menu")
            .join("Programs")
            .join("Startup");
        let Ok(children) = std::fs::read_dir(&startup) else {
            continue;
        };
        for child in children.flatten() {
            let path = child.path();
            if !path.is_file() {
                continue;
            }
            let name = path
                .file_stem()
                .map(|value| value.to_string_lossy().into_owned())
                .unwrap_or_else(|| child.file_name().to_string_lossy().into_owned());
            entries.push(StartupEntry {
                id: stable_hex_digest(
                    format!(
                        "startup|{}|{}",
                        startup.display(),
                        child.file_name().to_string_lossy()
                    )
                    .as_bytes(),
                ),
                name,
                command: path.display().to_string(),
                source: format!("startup-folder:{}", startup.display()),
                account_scope: scope.into(),
                registry_view: None,
                enabled: true,
                enabled_detail: "startup folder entries are enabled while present".into(),
                publisher: None,
            });
        }
    }
    entries.extend(service_startup_entries());
    entries.extend(scheduled_task_startup_entries());
    entries.sort_by_key(|entry| entry.name.to_lowercase());
    enrich_startup_publishers(&mut entries);
    entries
}

#[derive(Clone, Debug, Eq, PartialEq, serde::Serialize)]
pub struct StartupStateTarget {
    pub startup_id: String,
    pub name: String,
    pub command: String,
    pub source: String,
    pub registry_view: RegistryView,
    pub approved_key_path: String,
    pub prior_state_bytes: Option<Vec<u8>>,
    pub currently_enabled: bool,
}

pub fn validate_registry_startup_addition(
    key_path: &str,
    name: &str,
    command: &str,
) -> Result<(), String> {
    let normalized = key_path.replace('/', "\\");
    let lower = normalized.to_ascii_lowercase();
    let valid = matches!(
        lower.as_str(),
        "hklm\\software\\microsoft\\windows\\currentversion\\run"
            | "hklm\\software\\microsoft\\windows\\currentversion\\runonce"
            | "hkcu\\software\\microsoft\\windows\\currentversion\\run"
            | "hkcu\\software\\microsoft\\windows\\currentversion\\runonce"
    );
    if !valid {
        return Err("startup additions are limited to HKLM/HKCU Run and RunOnce keys".into());
    }
    if name.is_empty()
        || command.is_empty()
        || name.chars().any(char::is_control)
        || command.chars().any(char::is_control)
    {
        return Err(
            "startup name and command must be non-empty and contain no control characters".into(),
        );
    }
    Ok(())
}

pub fn write_registry_startup_entry(
    view: &RegistryView,
    key_path: &str,
    name: &str,
    command: &str,
) -> Result<(), String> {
    validate_registry_startup_addition(key_path, name, command)?;
    let normalized = key_path.replace('/', "\\");
    if registry_value_exists(view, key_path, name)? {
        return Err("startup value already exists; addition refused".into());
    }
    let normalized_lower = normalized.to_ascii_lowercase();
    let (root, relative) = if let Some(relative) = normalized_lower.strip_prefix("hklm\\") {
        (LOCAL_MACHINE, relative)
    } else if let Some(relative) = normalized_lower.strip_prefix("hkcu\\") {
        (CURRENT_USER, relative)
    } else {
        return Err("startup key must start with HKLM or HKCU".into());
    };
    let mut options = root.options();
    options.read().write().create();
    match view {
        RegistryView::X64 => options.wow64_64(),
        RegistryView::X86 => options.wow64_32(),
    };
    let key = options.open(relative).map_err(|error| error.to_string())?;
    if key
        .values()
        .map_err(|error| error.to_string())?
        .any(|(existing, _)| existing.eq_ignore_ascii_case(name))
    {
        return Err("startup value appeared before addition; mutation refused".into());
    }
    key.set_bytes(
        name,
        windows_registry::Type::String,
        &registry_string_bytes(command),
    )
    .map_err(|error| error.to_string())
}

pub fn valid_registry_string_value_input(key_path: &str, value_name: &str, data: &str) -> bool {
    !key_path.is_empty()
        && key_path.len() <= 1024
        && !value_name.is_empty()
        && value_name.len() <= 1024
        && data.len() <= 4096
        && !key_path.chars().any(|character| character.is_control())
        && !value_name.chars().any(|character| character.is_control())
        && !data.chars().any(|character| character.is_control())
}

pub fn write_registry_string_value(
    view: &RegistryView,
    key_path: &str,
    value_name: &str,
    data: &str,
) -> Result<(), String> {
    if !valid_registry_string_value_input(key_path, value_name, data) {
        return Err(
            "registry key path, value name, or data is empty, too long, or contains control characters"
                .into(),
        );
    }
    let normalized = key_path.replace('/', "\\").to_ascii_lowercase();
    let (root, relative) = if let Some(relative) = normalized.strip_prefix("hklm\\") {
        (LOCAL_MACHINE, relative)
    } else if let Some(relative) = normalized.strip_prefix("hkcu\\") {
        (CURRENT_USER, relative)
    } else {
        return Err("registry key must start with HKLM or HKCU".into());
    };
    let mut options = root.options();
    options.write();
    match view {
        RegistryView::X64 => options.wow64_64(),
        RegistryView::X86 => options.wow64_32(),
    };
    let key = options.open(relative).map_err(|error| error.to_string())?;
    key.set_bytes(
        value_name,
        windows_registry::Type::String,
        &registry_string_bytes(data),
    )
    .map_err(|error| error.to_string())
}

/// The OS light/dark application preference from the per-user personalization
/// key (`AppsUseLightTheme`). Absent or unreadable values mean light, matching
/// the shell default; this is a cosmetic preference read, never an error.
pub fn system_prefers_dark_theme() -> bool {
    use windows::Win32::System::Registry::{HKEY_CURRENT_USER, RRF_RT_REG_DWORD, RegGetValueW};
    use windows::core::{HSTRING, PCWSTR};

    let subkey = HSTRING::from(r"Software\Microsoft\Windows\CurrentVersion\Themes\Personalize");
    let value = HSTRING::from("AppsUseLightTheme");
    let mut data: u32 = 1;
    let mut size = std::mem::size_of::<u32>() as u32;
    let status = unsafe {
        RegGetValueW(
            HKEY_CURRENT_USER,
            PCWSTR::from_raw(subkey.as_ptr()),
            PCWSTR::from_raw(value.as_ptr()),
            RRF_RT_REG_DWORD,
            None,
            Some((&raw mut data).cast()),
            Some(&raw mut size),
        )
    };
    status.is_ok() && data == 0
}

/// Watch the per-user personalization key for OS light/dark theme changes.
/// Runs indefinitely on the calling thread: opens the key, waits for change
/// notifications, and calls `changed` with whether apps should be dark after
/// each one. Best-effort cosmetic watching:
/// if the key cannot be opened or the wait fails, the thread simply stops,
/// leaving the last known preference in place.
pub fn watch_system_theme_changes(changed: impl Fn(bool)) {
    use windows_sys::Win32::System::Registry::{
        HKEY_CURRENT_USER, KEY_NOTIFY, REG_NOTIFY_CHANGE_LAST_SET, RegNotifyChangeKeyValue,
        RegOpenKeyExW,
    };
    use windows_sys::Win32::System::Threading::{CreateEventW, INFINITE, WaitForSingleObject};

    unsafe {
        let mut key = std::mem::zeroed();
        let subkey: Vec<u16> = "Software\\Microsoft\\Windows\\CurrentVersion\\Themes\\Personalize"
            .encode_utf16()
            .chain(std::iter::once(0))
            .collect();
        if RegOpenKeyExW(HKEY_CURRENT_USER, subkey.as_ptr(), 0, KEY_NOTIFY, &mut key) != 0 {
            return;
        }
        // Auto-reset: the wait consumes each notification so the loop cannot
        // spin on a stale signalled state.
        let event = CreateEventW(std::ptr::null(), 0, 0, std::ptr::null());
        if event.is_null() {
            windows_sys::Win32::System::Registry::RegCloseKey(key);
            return;
        }
        loop {
            if RegNotifyChangeKeyValue(key, 1, REG_NOTIFY_CHANGE_LAST_SET, event, 1) != 0 {
                break;
            }
            if WaitForSingleObject(event, INFINITE) != 0 {
                break;
            }
            changed(system_prefers_dark_theme());
        }
        windows_sys::Win32::Foundation::CloseHandle(event);
        windows_sys::Win32::System::Registry::RegCloseKey(key);
    }
}

/// Write a machine-scope WCleaner registry marker, creating the product key
/// when necessary. This is intentionally limited to small ASCII provenance
/// markers; it is not a general registry-write surface. HKLM ACLs are owned
/// by the platform/installer rather than improvised here.
pub fn write_machine_wcleaner_marker(value_name: &str, data: &str) -> Result<(), String> {
    if value_name.is_empty()
        || value_name.len() > 128
        || data.len() > 128
        || value_name.chars().any(|c| c.is_control())
        || data.chars().any(|c| c.is_control())
    {
        return Err(
            "machine marker name/data is empty, too long, or contains control characters".into(),
        );
    }
    let key = windows_registry::LOCAL_MACHINE
        .options()
        .write()
        .create()
        .open(r"Software\WCleaner")
        .map_err(|error| error.to_string())?;
    key.set_string(value_name, data)
        .map_err(|error| error.to_string())
}

/// Read a machine-scope WCleaner registry marker. Missing key and missing
/// value both mean absent; malformed type or access failure is an error rather
/// than trusted/absent state.
pub fn read_machine_wcleaner_marker(value_name: &str) -> Result<Option<String>, String> {
    if value_name.is_empty() || value_name.len() > 128 || value_name.chars().any(|c| c.is_control())
    {
        return Err(
            "machine marker name is empty, too long, or contains control characters".into(),
        );
    }
    const HRESULT_FILE_NOT_FOUND: i32 = -2147024894; // HRESULT_FROM_WIN32(ERROR_FILE_NOT_FOUND)
    let key = match windows_registry::LOCAL_MACHINE
        .options()
        .read()
        .open(r"Software\WCleaner")
    {
        Ok(key) => key,
        Err(error) if error.code().0 == HRESULT_FILE_NOT_FOUND => return Ok(None),
        Err(error) => return Err(error.to_string()),
    };
    match key.get_string(value_name) {
        Ok(value) => Ok(Some(value)),
        Err(error) if error.code().0 == HRESULT_FILE_NOT_FOUND => Ok(None),
        Err(error) => Err(error.to_string()),
    }
}

/// Best-effort advisory write for an already recorded update event. The
/// generation check reduces races with a newer apply; it is not a transaction.
/// Never use a status value as recovery authority.
pub fn write_update_recovery_notice(
    generation: &str,
    notice: Option<wcleaner_core::update::UpdateRecoveryNotice>,
) -> Result<(), String> {
    wcleaner_core::update::publish_update_recovery_notice(
        generation,
        notice,
        read_machine_wcleaner_marker,
        write_machine_wcleaner_marker,
    )
}

/// Read only the public, bounded hint and provenance fingerprint from HKLM.
pub fn read_update_recovery_notice() -> Option<wcleaner_core::update::UpdateRecoveryNotice> {
    wcleaner_core::update::read_update_recovery_notice(read_machine_wcleaner_marker)
}

pub fn read_registry_string_value(
    view: &RegistryView,
    key_path: &str,
    value_name: &str,
) -> Result<Option<String>, String> {
    let key = open_registry_path(view, key_path).map_err(|error| error.to_string())?;
    match key.get_string(value_name) {
        Ok(value) => Ok(Some(value)),
        Err(_) => Ok(None),
    }
}

pub fn resolve_startup_state_target(
    startup_id: &str,
    expected_name: &str,
    expected_command: &str,
    expected_source: &str,
    expected_view: &RegistryView,
) -> Result<StartupStateTarget, String> {
    let matches = enumerate_startup_entries()
        .into_iter()
        .filter(|entry| entry.id == startup_id)
        .collect::<Vec<_>>();
    if matches.len() != 1 {
        return Err(format!(
            "startup entry ID must resolve to exactly one registry entry, found {}",
            matches.len()
        ));
    }
    let entry = &matches[0];
    if entry.name != expected_name
        || entry.command != expected_command
        || entry.source != expected_source
        || entry.registry_view.as_ref() != Some(expected_view)
    {
        return Err("startup entry changed since approval; mutation refused".into());
    }
    let Some(suffix) = entry
        .source
        .split_once('\\')
        .map(|(_, suffix)| suffix.to_string())
    else {
        return Err("startup entry source is not a registry Run/RunOnce key".into());
    };
    let normalized_suffix = suffix.replace('/', "\\");
    if !matches!(
        normalized_suffix.to_ascii_lowercase().as_str(),
        r"software\microsoft\windows\currentversion\run"
            | r"software\microsoft\windows\currentversion\runonce"
    ) {
        return Err("only registry Run/RunOnce startup entries are supported".into());
    }
    let root = entry
        .source
        .split('\\')
        .next()
        .unwrap_or_default()
        .to_ascii_uppercase();
    let leaf = normalized_suffix.rsplit('\\').next().unwrap_or("Run");
    let approved_key_path = format!(
        r"{root}\Software\Microsoft\Windows\CurrentVersion\Explorer\StartupApproved\{leaf}"
    );
    let prior_state_bytes = match open_registry_path(expected_view, &approved_key_path) {
        Ok(key) => key.values().ok().and_then(|mut values| {
            values
                .find(|(name, _)| name.eq_ignore_ascii_case(&entry.name))
                .map(|(_, value)| value.as_ref().to_vec())
        }),
        Err(_) => None,
    };
    Ok(StartupStateTarget {
        startup_id: entry.id.clone(),
        name: entry.name.clone(),
        command: entry.command.clone(),
        source: entry.source.clone(),
        registry_view: expected_view.clone(),
        approved_key_path,
        prior_state_bytes,
        currently_enabled: entry.enabled,
    })
}

pub fn resolve_startup_folder_entry(
    startup_id: &str,
    expected_name: &str,
    expected_command: &str,
    expected_source: &str,
) -> Result<StartupEntry, String> {
    let matches = enumerate_startup_entries()
        .into_iter()
        .filter(|entry| entry.id == startup_id)
        .collect::<Vec<_>>();
    if matches.len() != 1 {
        return Err(format!(
            "startup entry ID must resolve to exactly one startup-folder entry, found {}",
            matches.len()
        ));
    }
    let entry = matches[0].clone();
    if entry.name != expected_name
        || entry.command != expected_command
        || entry.source != expected_source
        || entry.registry_view.is_some()
    {
        return Err("startup folder entry changed since approval; mutation refused".into());
    }
    let Some(folder) = entry.source.strip_prefix("startup-folder:") else {
        return Err("startup entry source is not a startup folder".into());
    };
    let command_path = std::path::Path::new(&entry.command);
    if !command_path.is_absolute() {
        return Err("startup folder command must be an absolute file path".into());
    }
    let parent = command_path
        .parent()
        .map(|parent| wcleaner_core::normalize_path(&parent.to_string_lossy()))
        .unwrap_or_default();
    if parent != wcleaner_core::normalize_path(folder) {
        return Err("startup folder command escaped the approved startup folder".into());
    }
    if command_path
        .file_name()
        .and_then(|name| name.to_str())
        .is_none_or(str::is_empty)
    {
        return Err("startup folder command must name a file".into());
    }
    Ok(entry)
}

pub fn apply_startup_state_target(
    target: &StartupStateTarget,
    enabled: bool,
) -> Result<serde_json::Value, String> {
    let current = resolve_startup_state_target(
        &target.startup_id,
        &target.name,
        &target.command,
        &target.source,
        &target.registry_view,
    )?;
    if current.prior_state_bytes != target.prior_state_bytes {
        return Err("StartupApproved state changed after validation; mutation refused".into());
    }
    if current.currently_enabled == enabled {
        return Ok(serde_json::json!({
            "changed": false,
            "reason": "already in desired state",
            "approved_key_path": target.approved_key_path,
        }));
    }
    let normalized = target
        .approved_key_path
        .replace('/', "\\")
        .to_ascii_lowercase();
    let (root, relative) = if let Some(relative) = normalized.strip_prefix("hklm\\") {
        (LOCAL_MACHINE, relative)
    } else if let Some(relative) = normalized.strip_prefix("hkcu\\") {
        (CURRENT_USER, relative)
    } else {
        return Err("StartupApproved path must start with HKLM or HKCU".into());
    };
    let mut options = root.options();
    options.write().create();
    match target.registry_view {
        RegistryView::X64 => options.wow64_64(),
        RegistryView::X86 => options.wow64_32(),
    };
    let key = options.open(relative).map_err(|error| error.to_string())?;
    let mut bytes = current
        .prior_state_bytes
        .clone()
        .unwrap_or_else(|| vec![0u8; 12]);
    if bytes.is_empty() {
        bytes.resize(12, 0);
    }
    bytes[0] = if enabled { 2 } else { 3 };
    key.set_bytes(&target.name, windows_registry::Type::Bytes, &bytes)
        .map_err(|error| error.to_string())?;
    Ok(serde_json::json!({
        "changed": true,
        "enabled": enabled,
        "approved_key_path": target.approved_key_path,
        "prior_state_present": target.prior_state_bytes.is_some(),
        "state_bytes_written": bytes.len(),
    }))
}

struct ServiceHandleGuard(windows::Win32::System::Services::SC_HANDLE);

impl Drop for ServiceHandleGuard {
    fn drop(&mut self) {
        // SAFETY: the guard owns a live service or SCM handle from a successful
        // Open*/Create* call and closes it exactly once.
        unsafe {
            let _ = windows::Win32::System::Services::CloseServiceHandle(self.0);
        }
    }
}

enum StartupApprovedTable {
    OpenFailed,
    Unreadable,
    Values(std::collections::HashMap<String, (bool, String)>),
}

fn startup_approved_table(
    view: &RegistryView,
    root: &str,
    run_suffix: &str,
) -> StartupApprovedTable {
    let leaf = run_suffix.rsplit('\\').next().unwrap_or("Run");
    let approved = format!(
        r"{root}\Software\Microsoft\Windows\CurrentVersion\Explorer\StartupApproved\{leaf}"
    );
    let Ok(key) = open_registry_path(view, &approved) else {
        return StartupApprovedTable::OpenFailed;
    };
    let Ok(values) = key.values() else {
        return StartupApprovedTable::Unreadable;
    };
    let mut states = std::collections::HashMap::new();
    for (name, value) in values {
        let bytes: &[u8] = value.as_ref();
        let state = match bytes.first() {
            Some(3) => (false, "disabled in StartupApproved".to_string()),
            Some(2) => (true, "enabled in StartupApproved".to_string()),
            _ => (
                true,
                "unknown StartupApproved state; treated as enabled".to_string(),
            ),
        };
        states.insert(name.to_ascii_lowercase(), state);
    }
    StartupApprovedTable::Values(states)
}

fn startup_approved_state(table: &StartupApprovedTable, value_name: &str) -> (bool, String) {
    match table {
        StartupApprovedTable::OpenFailed => {
            (true, "no StartupApproved state; treated as enabled".into())
        }
        StartupApprovedTable::Unreadable => (
            true,
            "StartupApproved state unreadable; treated as enabled".into(),
        ),
        StartupApprovedTable::Values(states) => states
            .get(&value_name.to_ascii_lowercase())
            .cloned()
            .unwrap_or_else(|| (true, "no StartupApproved entry; treated as enabled".into())),
    }
}

fn service_startup_entries() -> Vec<StartupEntry> {
    use windows::Win32::System::Services::{
        ENUM_SERVICE_STATUS_PROCESSW, EnumServicesStatusExW, OpenSCManagerW, SC_ENUM_PROCESS_INFO,
        SC_MANAGER_ENUMERATE_SERVICE, SERVICE_AUTO_START, SERVICE_BOOT_START, SERVICE_DISABLED,
        SERVICE_STATE_ALL, SERVICE_SYSTEM_START, SERVICE_WIN32,
    };
    use windows::core::PCWSTR;

    let manager =
        unsafe { OpenSCManagerW(PCWSTR::null(), PCWSTR::null(), SC_MANAGER_ENUMERATE_SERVICE) };
    let Ok(manager) = manager else {
        return Vec::new();
    };
    let manager = ServiceHandleGuard(manager);
    let mut bytes_needed = 0u32;
    let mut returned = 0u32;
    let mut resume = 0u32;
    let _ = unsafe {
        EnumServicesStatusExW(
            manager.0,
            SC_ENUM_PROCESS_INFO,
            SERVICE_WIN32,
            SERVICE_STATE_ALL,
            None,
            &mut bytes_needed,
            &mut returned,
            Some(&mut resume),
            PCWSTR::null(),
        )
    };
    if bytes_needed == 0 {
        return Vec::new();
    }
    let mut buffer = vec![0u8; bytes_needed as usize];
    let mut entries = Vec::new();
    loop {
        returned = 0;
        let result = unsafe {
            EnumServicesStatusExW(
                manager.0,
                SC_ENUM_PROCESS_INFO,
                SERVICE_WIN32,
                SERVICE_STATE_ALL,
                Some(&mut buffer),
                &mut bytes_needed,
                &mut returned,
                Some(&mut resume),
                PCWSTR::null(),
            )
        };
        for index in 0..returned as usize {
            let status = unsafe {
                (buffer.as_ptr() as *const ENUM_SERVICE_STATUS_PROCESSW)
                    .add(index)
                    .read_unaligned()
            };
            let service_name = unsafe { status.lpServiceName.to_string() }.unwrap_or_default();
            let display_name = unsafe { status.lpDisplayName.to_string() }.unwrap_or_default();
            let (command, start_type) =
                service_config(manager.0, &service_name).unwrap_or_default();
            let enabled = start_type != SERVICE_DISABLED.0;
            let start_detail = match start_type {
                value if value == SERVICE_BOOT_START.0 => "boot start",
                value if value == SERVICE_SYSTEM_START.0 => "system start",
                value if value == SERVICE_AUTO_START.0 => "automatic start",
                value if value == SERVICE_DISABLED.0 => "disabled",
                _ => "manual or unknown start",
            };
            if !service_name.is_empty() {
                entries.push(StartupEntry {
                    id: stable_hex_digest(format!("startup-service|{service_name}").as_bytes()),
                    name: if display_name.is_empty() {
                        service_name.clone()
                    } else {
                        display_name
                    },
                    command,
                    source: format!("service:{service_name}"),
                    account_scope: "machine".into(),
                    registry_view: None,
                    enabled,
                    enabled_detail: start_detail.into(),
                    publisher: None,
                });
            }
        }
        if result.is_ok() || resume == 0 {
            break;
        }
    }
    entries
}

fn service_config(
    manager: windows::Win32::System::Services::SC_HANDLE,
    service_name: &str,
) -> Option<(String, u32)> {
    let (_, command, start_type) = service_config_details(manager, service_name)?;
    Some((command, start_type))
}

/// Look up one service directly through the SCM instead of enumerating every
/// Run key, startup folder, task, and service for service-only commands.
pub fn service_startup_entry(service_name: &str) -> Option<StartupEntry> {
    use windows::Win32::System::Services::{
        OpenSCManagerW, SC_MANAGER_CONNECT, SERVICE_AUTO_START, SERVICE_BOOT_START,
        SERVICE_DISABLED, SERVICE_SYSTEM_START,
    };
    use windows::core::PCWSTR;

    if service_name.is_empty() {
        return None;
    }
    let manager = ServiceHandleGuard(
        unsafe { OpenSCManagerW(PCWSTR::null(), PCWSTR::null(), SC_MANAGER_CONNECT) }.ok()?,
    );
    let (display_name, command, start_type) = service_config_details(manager.0, service_name)?;
    let enabled = start_type != SERVICE_DISABLED.0;
    let start_detail = match start_type {
        value if value == SERVICE_BOOT_START.0 => "boot start",
        value if value == SERVICE_SYSTEM_START.0 => "system start",
        value if value == SERVICE_AUTO_START.0 => "automatic start",
        value if value == SERVICE_DISABLED.0 => "disabled",
        _ => "manual or unknown start",
    };
    Some(StartupEntry {
        id: stable_hex_digest(format!("startup-service|{service_name}").as_bytes()),
        name: if display_name.is_empty() {
            service_name.to_string()
        } else {
            display_name
        },
        command,
        source: format!("service:{service_name}"),
        account_scope: "machine".into(),
        registry_view: None,
        enabled,
        enabled_detail: start_detail.into(),
        publisher: None,
    })
}

fn service_config_details(
    manager: windows::Win32::System::Services::SC_HANDLE,
    service_name: &str,
) -> Option<(String, String, u32)> {
    use windows::Win32::System::Services::{
        OpenServiceW, QUERY_SERVICE_CONFIGW, QueryServiceConfigW, SERVICE_QUERY_CONFIG,
    };

    let service_name_wide: Vec<u16> = service_name
        .encode_utf16()
        .chain(std::iter::once(0))
        .collect();
    let service = ServiceHandleGuard(
        unsafe {
            OpenServiceW(
                manager,
                windows::core::PCWSTR(service_name_wide.as_ptr()),
                SERVICE_QUERY_CONFIG,
            )
        }
        .ok()?,
    );
    let mut needed = 0u32;
    let _ = unsafe { QueryServiceConfigW(service.0, None, 0, &mut needed) };
    if needed == 0 {
        return None;
    }
    let mut buffer = vec![0u8; needed as usize];
    let result = unsafe {
        QueryServiceConfigW(
            service.0,
            Some(buffer.as_mut_ptr() as *mut QUERY_SERVICE_CONFIGW),
            needed,
            &mut needed,
        )
    };
    result.ok()?;
    let config = unsafe { (buffer.as_ptr() as *const QUERY_SERVICE_CONFIGW).read_unaligned() };
    let display_name = unsafe { config.lpDisplayName.to_string() }.unwrap_or_default();
    let command = unsafe { config.lpBinaryPathName.to_string() }.unwrap_or_default();
    Some((display_name, command, config.dwStartType.0))
}

pub const SERVICE_START_TYPE_AUTOMATIC: u32 = 2;
pub const SERVICE_START_TYPE_MANUAL: u32 = 3;
pub const SERVICE_START_TYPE_DISABLED: u32 = 4;

pub fn valid_service_control_start_type(start_type: u32) -> bool {
    matches!(
        start_type,
        SERVICE_START_TYPE_AUTOMATIC | SERVICE_START_TYPE_MANUAL | SERVICE_START_TYPE_DISABLED
    )
}

pub fn valid_service_name(service_name: &str) -> bool {
    !service_name.is_empty()
        && service_name.len() <= 256
        && !service_name
            .chars()
            .any(|character| character.is_control() || matches!(character, '/' | '\\'))
}

pub trait ServiceConfigIo {
    fn query_start_type(&mut self, service_name: &str) -> Result<u32, String>;
    fn set_start_type(&mut self, service_name: &str, start_type: u32) -> Result<(), String>;
}

pub fn change_service_start_type(
    io: &mut dyn ServiceConfigIo,
    service_name: &str,
    desired_start_type: u32,
) -> Result<serde_json::Value, String> {
    if !valid_service_name(service_name) {
        return Err(
            "service name is empty, too long, or contains control/separator characters".into(),
        );
    }
    if !valid_service_control_start_type(desired_start_type) {
        return Err(format!(
            "start type {desired_start_type} is not user-controllable; only automatic, manual, or disabled are allowed"
        ));
    }
    if let Some(reason) = service_protection_reason(service_name) {
        return Err(format!(
            "service {service_name} is protected as {reason}; start type changes are refused"
        ));
    }
    let original_start_type = io.query_start_type(service_name)?;
    if original_start_type == desired_start_type {
        return Ok(serde_json::json!({
            "service_name": service_name,
            "original_start_type": original_start_type,
            "desired_start_type": desired_start_type,
            "verified_start_type": desired_start_type,
            "changed": false,
            "status": "already_in_desired_state",
        }));
    }
    io.set_start_type(service_name, desired_start_type)?;
    let verified_start_type = io.query_start_type(service_name)?;
    if verified_start_type != desired_start_type {
        return Err(format!(
            "service {service_name} start type verification failed: expected {desired_start_type}, observed {verified_start_type}; original was {original_start_type}"
        ));
    }
    Ok(serde_json::json!({
        "service_name": service_name,
        "original_start_type": original_start_type,
        "desired_start_type": desired_start_type,
        "verified_start_type": verified_start_type,
        "changed": true,
        "status": "changed",
        "reversal": format!("restore start type {original_start_type} to reverse this change"),
    }))
}

pub fn valid_scheduled_task_identity(task_path: &str, task_name: &str) -> bool {
    !task_name.is_empty()
        && task_name.len() <= 512
        && !task_path.is_empty()
        && task_path.len() <= 512
        && !task_name.chars().any(|character| character.is_control())
        && !task_path.chars().any(|character| character.is_control())
        && !task_name.contains(['/', '\\'])
        // The Windows commands for tasks read these as a pattern, which could
        // match a task that nobody approved.
        && !task_name.contains(['*', '?', '[', ']'])
        && !task_path.contains(['*', '?', '[', ']'])
}

pub trait ScheduledTaskIo {
    fn query_task_state(&mut self, task_path: &str, task_name: &str) -> Result<String, String>;
    fn set_task_enabled(
        &mut self,
        task_path: &str,
        task_name: &str,
        enabled: bool,
    ) -> Result<(), String>;
}

pub fn change_scheduled_task_enabled(
    io: &mut dyn ScheduledTaskIo,
    task_path: &str,
    task_name: &str,
    desired_enabled: bool,
) -> Result<serde_json::Value, String> {
    if !valid_scheduled_task_identity(task_path, task_name) {
        return Err(
            "scheduled task path/name is empty, too long, or contains control or separator characters"
                .into(),
        );
    }
    if let Some(reason) = scheduled_task_protection_reason(task_path, task_name) {
        return Err(format!(
            "scheduled task {task_path}{task_name} is protected as {reason}; state changes are refused"
        ));
    }
    let original_state = io.query_task_state(task_path, task_name)?;
    let currently_enabled = !original_state.eq_ignore_ascii_case("disabled");
    if currently_enabled == desired_enabled {
        return Ok(serde_json::json!({
            "task_path": task_path,
            "task_name": task_name,
            "original_state": original_state,
            "desired_enabled": desired_enabled,
            "verified_state": original_state,
            "changed": false,
            "status": "already_in_desired_state",
        }));
    }
    io.set_task_enabled(task_path, task_name, desired_enabled)?;
    let verified_state = io.query_task_state(task_path, task_name)?;
    let verified_enabled = !verified_state.eq_ignore_ascii_case("disabled");
    if verified_enabled != desired_enabled {
        return Err(format!(
            "scheduled task {task_path}{task_name} verification failed: desired enabled={desired_enabled}, observed state {verified_state}; original state was {original_state}"
        ));
    }
    Ok(serde_json::json!({
        "task_path": task_path,
        "task_name": task_name,
        "original_state": original_state,
        "desired_enabled": desired_enabled,
        "verified_state": verified_state,
        "changed": true,
        "status": "changed",
        "reversal": format!("restore previous state {original_state} to reverse this change"),
    }))
}

pub struct WindowsScheduledTaskIo;

fn run_scheduled_task_powershell(
    script: &str,
    task_path: &str,
    task_name: &str,
    error_context: &str,
) -> Result<std::process::Output, String> {
    let output = background_powershell::output(
        script,
        &[
            ("WCLEANER_TASK_PATH", task_path),
            ("WCLEANER_TASK_NAME", task_name),
        ],
    )
    .map_err(|error| format!("failed to start PowerShell {error_context}: {error}"))?;
    if !output.status.success() {
        return Err(format!(
            "PowerShell {error_context} failed: {}",
            String::from_utf8_lossy(&output.stderr)
        ));
    }
    Ok(output)
}

pub fn validate_scheduled_task_action(program: &str, arguments: &str) -> Result<(), String> {
    if program.is_empty() || program.len() > 1024 || program.chars().any(|c| c.is_control()) {
        return Err(
            "scheduled task action program is empty, too long, or contains control characters"
                .into(),
        );
    }
    let path = std::path::Path::new(program);
    if !path.is_absolute() {
        return Err("scheduled task action program must be an absolute path".into());
    }
    if !path.is_file() {
        return Err("scheduled task action program does not exist or is not a file".into());
    }
    if arguments.len() > 1024 || arguments.chars().any(|c| c.is_control()) {
        return Err(
            "scheduled task action arguments are too long or contain control characters".into(),
        );
    }
    Ok(())
}

pub fn create_scheduled_task_logon(
    task_path: &str,
    task_name: &str,
    program: &str,
    arguments: &str,
) -> Result<serde_json::Value, String> {
    if !valid_scheduled_task_identity(task_path, task_name) {
        return Err("scheduled task identity is invalid".into());
    }
    validate_scheduled_task_action(program, arguments)?;
    let task_file = std::path::Path::new(r"C:\Windows\System32\Tasks")
        .join(task_path.trim_matches('\\'))
        .join(task_name);
    if task_file.exists() {
        return Err(format!(
            "scheduled task {task_path}{task_name} already exists; refusing to overwrite"
        ));
    }
    let script = "$action = if ([string]::IsNullOrEmpty($env:WCLEANER_TASK_ARGUMENTS)) { New-ScheduledTaskAction -Execute $env:WCLEANER_TASK_PROGRAM } else { New-ScheduledTaskAction -Execute $env:WCLEANER_TASK_PROGRAM -Argument $env:WCLEANER_TASK_ARGUMENTS }; $trigger = New-ScheduledTaskTrigger -AtLogOn; Register-ScheduledTask -TaskName $env:WCLEANER_TASK_NAME -TaskPath $env:WCLEANER_TASK_PATH -Action $action -Trigger $trigger -ErrorAction Stop | Out-Null";
    let output = background_powershell::output(
        script,
        &[
            ("WCLEANER_TASK_PATH", task_path),
            ("WCLEANER_TASK_NAME", task_name),
            ("WCLEANER_TASK_PROGRAM", program),
            ("WCLEANER_TASK_ARGUMENTS", arguments),
        ],
    )
    .map_err(|error| format!("failed to start PowerShell scheduled task creation: {error}"))?;
    if !output.status.success() {
        return Err(format!(
            "PowerShell scheduled task creation failed: {}",
            String::from_utf8_lossy(&output.stderr)
        ));
    }
    let mut io = WindowsScheduledTaskIo;
    let state = io
        .query_task_state(task_path, task_name)
        .map_err(|error| format!("scheduled task creation did not verify afterwards: {error}"))?;
    Ok(serde_json::json!({
        "task_path": task_path,
        "task_name": task_name,
        "action_program": program,
        "action_arguments": arguments,
        "trigger": "at-logon",
        "state_after_creation": state,
        "reversal": format!("unregister the created task exactly: Unregister-ScheduledTask -TaskName <name> -TaskPath <path> for {task_path}{task_name}")
    }))
}

impl ScheduledTaskIo for WindowsScheduledTaskIo {
    fn query_task_state(&mut self, task_path: &str, task_name: &str) -> Result<String, String> {
        let output = run_scheduled_task_powershell(
            "$task = Get-ScheduledTask -TaskName $env:WCLEANER_TASK_NAME -TaskPath $env:WCLEANER_TASK_PATH -ErrorAction Stop; if (@($task).Count -ne 1) { Write-Error 'task identity is not unique'; exit 3 }; Write-Output $task.State.ToString()",
            task_path,
            task_name,
            "scheduled task query",
        )?;
        let state = String::from_utf8_lossy(&output.stdout).trim().to_string();
        if state.is_empty() {
            return Err(format!(
                "scheduled task {task_path}{task_name} state query returned no state"
            ));
        }
        Ok(state)
    }

    fn set_task_enabled(
        &mut self,
        task_path: &str,
        task_name: &str,
        enabled: bool,
    ) -> Result<(), String> {
        let verb = if enabled { "Enable" } else { "Disable" };
        let script = format!(
            "{verb}-ScheduledTask -TaskName $env:WCLEANER_TASK_NAME -TaskPath $env:WCLEANER_TASK_PATH -ErrorAction Stop | Out-Null"
        );
        run_scheduled_task_powershell(
            &script,
            task_path,
            task_name,
            "scheduled task state change",
        )?;
        Ok(())
    }
}

pub struct WindowsServiceConfigIo;

pub fn validate_service_addition_input(
    service_name: &str,
    display_name: &str,
    binary_path: &str,
    start_type: u32,
) -> Result<(), String> {
    if !valid_service_name(service_name) {
        return Err("service name is empty, too long, or contains invalid characters".into());
    }
    if let Some(reason) = service_protection_reason(service_name) {
        return Err(format!(
            "service {service_name} is protected as {reason}; creation under a protected name is refused"
        ));
    }
    if display_name.is_empty()
        || display_name.len() > 256
        || display_name.chars().any(|c| c.is_control())
    {
        return Err(
            "service display name is empty, too long, or contains control characters".into(),
        );
    }
    if binary_path.is_empty()
        || binary_path.len() > 1024
        || binary_path.chars().any(|c| c.is_control() || c == '"')
    {
        return Err(
            "service binary path is empty, too long, or contains quotes or control characters"
                .into(),
        );
    }
    let binary = std::path::Path::new(binary_path);
    if !binary.is_absolute() {
        return Err("service binary path must be absolute".into());
    }
    if !binary.is_file() {
        return Err("service binary does not exist or is not a file".into());
    }
    if !valid_service_control_start_type(start_type) {
        return Err("service start type must be automatic (2), manual (3), or disabled (4)".into());
    }
    Ok(())
}

/// Without the quotes Windows would try `C:\Program.exe` first for a program
/// in `C:\Program Files`, and run it with the rights of the service.
fn service_command_line(binary_path: &str) -> String {
    format!("\"{binary_path}\"")
}

pub fn create_service(
    service_name: &str,
    display_name: &str,
    binary_path: &str,
    start_type: u32,
) -> Result<serde_json::Value, String> {
    use windows::Win32::System::Services::{
        CreateServiceW, OpenSCManagerW, OpenServiceW, SC_MANAGER_ALL_ACCESS, SC_MANAGER_CONNECT,
        SERVICE_ERROR, SERVICE_QUERY_CONFIG, SERVICE_START_TYPE, SERVICE_WIN32_OWN_PROCESS,
    };
    use windows::core::PCWSTR;

    validate_service_addition_input(service_name, display_name, binary_path, start_type)?;
    let wide =
        |value: &str| -> Vec<u16> { value.encode_utf16().chain(std::iter::once(0)).collect() };
    let name_wide = wide(service_name);
    let display_wide = wide(display_name);
    let binary_wide = wide(&service_command_line(binary_path));
    let manager = ServiceHandleGuard(
        unsafe { OpenSCManagerW(PCWSTR::null(), PCWSTR::null(), SC_MANAGER_CONNECT) }
            .map_err(|error| format!("service control manager unavailable: {error}"))?,
    );
    if let Ok(existing) =
        unsafe { OpenServiceW(manager.0, PCWSTR(name_wide.as_ptr()), SERVICE_QUERY_CONFIG) }
    {
        let _existing = ServiceHandleGuard(existing);
        return Err(format!(
            "service {service_name} already exists; refusing to overwrite"
        ));
    }
    let manager = ServiceHandleGuard(
        unsafe { OpenSCManagerW(PCWSTR::null(), PCWSTR::null(), SC_MANAGER_ALL_ACCESS) }.map_err(
            |error| format!("service control manager unavailable for creation: {error}"),
        )?,
    );
    // SAFETY: all wide strings are valid null-terminated UTF-16 buffers that outlive the
    // call; the manager handle is valid; the returned service handle is closed before return.
    let service = ServiceHandleGuard(
        unsafe {
            CreateServiceW(
                manager.0,
                PCWSTR(name_wide.as_ptr()),
                PCWSTR(display_wide.as_ptr()),
                SERVICE_QUERY_CONFIG,
                SERVICE_WIN32_OWN_PROCESS,
                SERVICE_START_TYPE(start_type),
                SERVICE_ERROR(1),
                PCWSTR(binary_wide.as_ptr()),
                PCWSTR::null(),
                None,
                PCWSTR::null(),
                PCWSTR::null(),
                PCWSTR::null(),
            )
        }
        .map_err(|error| format!("service {service_name} creation failed: {error}"))?,
    );
    drop(service);
    let mut io = WindowsServiceConfigIo;
    let verified = io
        .query_start_type(service_name)
        .map_err(|error| format!("service creation did not verify afterwards: {error}"))?;
    if verified != start_type {
        return Err(format!(
            "service created but verification shows start type {verified}, expected {start_type}"
        ));
    }
    Ok(serde_json::json!({
        "service_name": service_name,
        "display_name": display_name,
        "binary_path": binary_path,
        "start_type": start_type,
        "service_type": "win32-own-process",
        "error_control": "normal",
        "reversal": format!("delete the created service exactly: sc.exe delete {service_name} after stopping it")
    }))
}

pub fn remove_service(service_name: &str) -> Result<serde_json::Value, String> {
    use windows::Win32::System::Services::{
        DeleteService, OpenSCManagerW, OpenServiceW, SC_MANAGER_CONNECT, SERVICE_QUERY_STATUS,
    };
    const DELETE_ACCESS: u32 = 0x0001_0000;
    use windows::core::PCWSTR;

    if !valid_service_name(service_name) {
        return Err("service name is invalid".into());
    }
    if let Some(reason) = service_protection_reason(service_name) {
        return Err(format!(
            "service {service_name} is protected as {reason}; removal is refused"
        ));
    }
    let manager = ServiceHandleGuard(
        unsafe { OpenSCManagerW(PCWSTR::null(), PCWSTR::null(), SC_MANAGER_CONNECT) }
            .map_err(|error| format!("service control manager unavailable: {error}"))?,
    );
    let Some((binary_command, start_type)) = service_config(manager.0, service_name) else {
        return Err(format!(
            "service {service_name} does not exist or cannot be queried"
        ));
    };
    let name_wide: Vec<u16> = service_name
        .encode_utf16()
        .chain(std::iter::once(0))
        .collect();
    // SAFETY: `name_wide` is a valid null-terminated UTF-16 buffer that outlives the call;
    // the returned service handle is closed before returning.
    let service = ServiceHandleGuard(
        unsafe {
            OpenServiceW(
                manager.0,
                PCWSTR(name_wide.as_ptr()),
                DELETE_ACCESS | SERVICE_QUERY_STATUS,
            )
        }
        .map_err(|error| format!("service {service_name} open for deletion failed: {error}"))?,
    );
    // SAFETY: `service` is a valid handle with DELETE access; DeleteService either marks
    // the service for deletion or fails atomically.
    unsafe { DeleteService(service.0) }
        .map_err(|error| format!("service {service_name} deletion failed: {error}"))?;
    drop(service);
    let still_there = service_config(manager.0, service_name);
    let marked_pending = still_there.is_some();
    Ok(serde_json::json!({
        "service_name": service_name,
        "deleted": !marked_pending,
        "marked_for_deletion": marked_pending,
        "captured_configuration": {
            "binary_path_command": binary_command,
            "start_type": start_type,
        },
        "reversal": if marked_pending {
            "service is still stopping; recreation with the captured configuration is only safe after deletion completes"
        } else {
            "recreate the service with the captured configuration (binary path and start type) using autoruns service-add or sc.exe create"
        }
    }))
}

pub fn remove_scheduled_task(
    task_path: &str,
    task_name: &str,
) -> Result<serde_json::Value, String> {
    if !valid_scheduled_task_identity(task_path, task_name) {
        return Err("scheduled task identity is invalid".into());
    }
    if let Some(reason) = scheduled_task_protection_reason(task_path, task_name) {
        return Err(format!(
            "scheduled task {task_path}{task_name} is protected as {reason}; removal is refused"
        ));
    }
    let query = run_scheduled_task_powershell(
        "$task = Get-ScheduledTask -TaskName $env:WCLEANER_TASK_NAME -TaskPath $env:WCLEANER_TASK_PATH -ErrorAction Stop; if (@($task).Count -ne 1) { Write-Error 'task identity is not unique'; exit 3 }; Export-ScheduledTask -TaskName $env:WCLEANER_TASK_NAME -TaskPath $env:WCLEANER_TASK_PATH",
        task_path,
        task_name,
        "scheduled task xml export",
    )?;
    let xml = String::from_utf8_lossy(&query.stdout).trim().to_string();
    if xml.len() < 32 || !xml.contains("<Task") {
        return Err("scheduled task XML export did not produce a backup definition; removal stopped before mutation".into());
    }
    run_scheduled_task_powershell(
        "Unregister-ScheduledTask -TaskName $env:WCLEANER_TASK_NAME -TaskPath $env:WCLEANER_TASK_PATH -Confirm:$false -ErrorAction Stop",
        task_path,
        task_name,
        "scheduled task removal",
    )?;
    let verify = background_powershell::output(
        "if (Get-ScheduledTask -TaskName $env:WCLEANER_TASK_NAME -TaskPath $env:WCLEANER_TASK_PATH -ErrorAction SilentlyContinue) { exit 1 }",
        &[("WCLEANER_TASK_PATH", task_path), ("WCLEANER_TASK_NAME", task_name)],
    )
    .map_err(|error| format!("failed to verify scheduled task removal: {error}"))?;
    if !verify.status.success() {
        return Err("scheduled task still exists after removal".into());
    }
    Ok(serde_json::json!({
        "task_path": task_path,
        "task_name": task_name,
        "deleted": true,
        "definition_xml_backup": xml,
        "reversal": "re-register the task from the journaled definition XML backup with Register-ScheduledTask or schtasks /create /xml"
    }))
}

impl ServiceConfigIo for WindowsServiceConfigIo {
    fn query_start_type(&mut self, service_name: &str) -> Result<u32, String> {
        use windows::Win32::System::Services::{OpenSCManagerW, SC_MANAGER_CONNECT};
        use windows::core::PCWSTR;

        let manager = ServiceHandleGuard(
            unsafe { OpenSCManagerW(PCWSTR::null(), PCWSTR::null(), SC_MANAGER_CONNECT) }
                .map_err(|error| format!("service control manager unavailable: {error}"))?,
        );
        service_config(manager.0, service_name)
            .map(|(_, start_type)| start_type)
            .ok_or_else(|| format!("service {service_name} start type query failed"))
    }

    fn set_start_type(&mut self, service_name: &str, start_type: u32) -> Result<(), String> {
        use windows::Win32::System::Services::{
            ChangeServiceConfigW, ENUM_SERVICE_TYPE, OpenSCManagerW, OpenServiceW,
            SC_MANAGER_CONNECT, SERVICE_CHANGE_CONFIG, SERVICE_ERROR, SERVICE_NO_CHANGE,
            SERVICE_START_TYPE,
        };
        use windows::core::PCWSTR;

        let manager = ServiceHandleGuard(
            unsafe { OpenSCManagerW(PCWSTR::null(), PCWSTR::null(), SC_MANAGER_CONNECT) }
                .map_err(|error| format!("service control manager unavailable: {error}"))?,
        );
        let service_name_wide: Vec<u16> = service_name
            .encode_utf16()
            .chain(std::iter::once(0))
            .collect();
        // SAFETY: `service_name_wide` is a valid null-terminated UTF-16 buffer that
        // outlives the call; the returned service handle is closed before returning.
        let service = ServiceHandleGuard(
            unsafe {
                OpenServiceW(
                    manager.0,
                    PCWSTR(service_name_wide.as_ptr()),
                    SERVICE_CHANGE_CONFIG | windows::Win32::System::Services::SERVICE_QUERY_CONFIG,
                )
            }
            .map_err(|error| format!("service {service_name} open for change failed: {error}"))?,
        );
        // SAFETY: all unchanged fields use SERVICE_NO_CHANGE sentinels or null pointers
        // per the ChangeServiceConfigW contract; `service` is a valid handle.
        let changed = unsafe {
            ChangeServiceConfigW(
                service.0,
                ENUM_SERVICE_TYPE(SERVICE_NO_CHANGE),
                SERVICE_START_TYPE(start_type),
                SERVICE_ERROR(SERVICE_NO_CHANGE),
                PCWSTR::null(),
                PCWSTR::null(),
                None,
                PCWSTR::null(),
                PCWSTR::null(),
                PCWSTR::null(),
                PCWSTR::null(),
            )
        };
        drop(service);
        changed
            .map_err(|error| format!("service {service_name} start type change failed: {error}"))?;
        Ok(())
    }
}

fn scheduled_task_startup_entries() -> Vec<StartupEntry> {
    let root = std::path::PathBuf::from(r"C:\Windows\System32\Tasks");
    let mut entries = Vec::new();
    collect_scheduled_task_entries(&root, &root, 0, &mut entries);
    entries
}

fn collect_scheduled_task_entries(
    root: &std::path::Path,
    directory: &std::path::Path,
    depth: usize,
    entries: &mut Vec<StartupEntry>,
) {
    if depth > 8 || entries.len() >= 5000 {
        return;
    }
    let Ok(children) = std::fs::read_dir(directory) else {
        return;
    };
    for child in children.flatten() {
        let path = child.path();
        let Ok(file_type) = child.file_type() else {
            continue;
        };
        if file_type.is_dir() {
            collect_scheduled_task_entries(root, &path, depth + 1, entries);
        } else if file_type.is_file()
            && let Some(entry) = scheduled_task_entry(root, &path)
        {
            entries.push(entry);
        }
    }
}

fn scheduled_task_entry(root: &std::path::Path, path: &std::path::Path) -> Option<StartupEntry> {
    let bytes = std::fs::read(path).ok()?;
    let xml = if bytes.starts_with(&[0xff, 0xfe]) {
        let bytes = &bytes[2..];
        let units = (0..bytes.len() / 2)
            .map(|index| u16::from_le_bytes([bytes[index * 2], bytes[index * 2 + 1]]))
            .collect::<Vec<_>>();
        String::from_utf16_lossy(&units)
    } else {
        String::from_utf8_lossy(&bytes).into_owned()
    };
    if !xml.contains("<Task") {
        return None;
    }
    let relative = path
        .strip_prefix(root)
        .unwrap_or(path)
        .display()
        .to_string()
        .replace('\\', "/");
    let uri = xml_tag_text(&xml, "URI")
        .unwrap_or_else(|| format!("/{relative}"))
        .replace('\\', "/");
    let command = xml_tag_text(&xml, "Command").unwrap_or_default();
    let arguments = xml_tag_text(&xml, "Arguments").unwrap_or_default();
    let command = if arguments.is_empty() {
        command
    } else {
        format!("{command} {arguments}")
    };
    let enabled = xml_tag_text(&xml, "Enabled")
        .map(|value| !value.eq_ignore_ascii_case("false"))
        .unwrap_or(true);
    let mut triggers = Vec::new();
    for (tag, label) in [
        ("BootTrigger", "boot"),
        ("LogonTrigger", "logon"),
        ("TimeTrigger", "time"),
        ("CalendarTrigger", "calendar"),
        ("EventTrigger", "event"),
    ] {
        if xml.contains(tag) {
            triggers.push(label);
        }
    }
    let name = uri
        .trim_matches('/')
        .rsplit('/')
        .next()
        .unwrap_or(&uri)
        .to_string();
    Some(StartupEntry {
        id: stable_hex_digest(format!("startup-task|{uri}").as_bytes()),
        name,
        command,
        source: format!("scheduled-task:{uri}"),
        account_scope: "machine".into(),
        registry_view: None,
        enabled,
        enabled_detail: format!(
            "{}; triggers: {}",
            if enabled { "enabled" } else { "disabled" },
            if triggers.is_empty() {
                "unknown".into()
            } else {
                triggers.join(",")
            }
        ),
        publisher: None,
    })
}

fn xml_tag_text(xml: &str, tag: &str) -> Option<String> {
    let open = format!("<{tag}>");
    let close = format!("</{tag}>");
    let start = xml.find(&open)? + open.len();
    let end = xml[start..].find(&close)? + start;
    Some(xml[start..end].trim().to_string())
}

fn query_windows_system_root() -> Option<String> {
    let mut buffer = [0u16; 1024];
    // SAFETY: `buffer` is valid writable UTF-16 storage for the length passed
    // to GetSystemWindowsDirectoryW. The returned count is bounds-checked before use.
    let written = unsafe {
        windows::Win32::System::SystemInformation::GetSystemWindowsDirectoryW(Some(&mut buffer))
    } as usize;
    if written == 0 || written >= buffer.len() {
        return None;
    }
    String::from_utf16(&buffer[..written])
        .ok()
        .filter(|value| !value.trim().is_empty())
}

pub(crate) fn windows_system_root() -> Option<String> {
    static ROOT: std::sync::OnceLock<Option<String>> = std::sync::OnceLock::new();
    ROOT.get_or_init(query_windows_system_root).clone()
}

pub(crate) fn is_system_apps_install_path(path: &str) -> bool {
    let normalized_path = path
        .replace('/', "\\")
        .trim_end_matches('\\')
        .to_ascii_lowercase();
    if normalized_path.is_empty() {
        return false;
    }
    let mut roots = vec![r"c:\windows".to_string()];
    if let Some(root) = windows_system_root() {
        roots.push(root.replace('/', "\\").trim_end_matches('\\').to_string());
    }
    roots.sort();
    roots.dedup();
    roots.into_iter().any(|root| {
        let system_apps = format!("{}\\systemapps", root.to_ascii_lowercase());
        normalized_path == system_apps || normalized_path.starts_with(&format!("{system_apps}\\"))
    })
}

#[derive(Clone, Debug, Eq, PartialEq, serde::Serialize, serde::Deserialize)]
pub struct StoreAppEntry {
    pub name: String,
    /// The name Start shows. Presentation only: it follows the display
    /// language and is never part of the approved identity.
    #[serde(default, skip_serializing_if = "String::is_empty")]
    pub display_name: String,
    pub package_full_name: String,
    pub version: String,
    pub publisher: String,
    pub install_location: Option<String>,
    pub framework: bool,
    pub resource_package: bool,
    pub non_removable: bool,
    pub system_app: bool,
    pub signature_kind: u32,
    pub dependencies: Vec<String>,
    #[serde(default)]
    pub package_family_name: String,
    #[serde(default)]
    pub architecture: String,
    #[serde(default)]
    pub publisher_id: String,
    #[serde(default)]
    pub resource_id: String,
    #[serde(default)]
    pub bundle: bool,
    #[serde(default)]
    pub optional: bool,
    #[serde(default)]
    pub development_mode: bool,
    #[serde(default)]
    pub status_ok: Option<bool>,
    #[serde(default)]
    pub status_details: Vec<String>,
    /// Whether `non_removable` is positive evidence rather than an unknown
    /// default. Removal and reset fail closed when this evidence is absent.
    #[serde(default)]
    pub non_removable_known: bool,
}

pub fn store_app_identity_sha256(entry: &StoreAppEntry) -> String {
    let mut identity = entry.clone();
    identity.display_name.clear();
    identity.status_ok = None;
    identity.status_details.clear();
    let encoded = serde_json::to_vec(&identity).unwrap_or_default();
    approval_fingerprint(&encoded)
}

pub fn store_app_cleanup_target(entry: &StoreAppEntry) -> wcleaner_core::CleanupTarget {
    wcleaner_core::CleanupTarget::StoreAppPackage {
        package_full_name: entry.package_full_name.clone(),
        expected_identity_sha256: store_app_identity_sha256(entry),
    }
}

pub fn validate_store_app_removable(entry: &StoreAppEntry) -> Result<(), String> {
    if !entry.non_removable_known {
        return Err(
            "Windows non-removable package evidence is unavailable; removal/reset is refused fail-closed"
                .into(),
        );
    }
    if entry.non_removable {
        return Err("package is marked non-removable by Windows".into());
    }
    if entry.system_app {
        return Err("SystemApps package removal is protected".into());
    }
    if entry.framework {
        return Err(
            "framework package removal is protected because other apps may depend on it".into(),
        );
    }
    if entry.resource_package {
        return Err(
            "resource package removal is protected; remove the parent package instead".into(),
        );
    }
    if entry.package_full_name.trim().is_empty() {
        return Err("package full name is empty".into());
    }
    Ok(())
}

pub fn store_app_dependents(package_full_name: &str, entries: &[StoreAppEntry]) -> Vec<String> {
    let mut dependents = entries
        .iter()
        .filter(|entry| {
            entry.package_full_name != package_full_name
                && entry
                    .dependencies
                    .iter()
                    .any(|dependency| dependency == package_full_name)
        })
        .map(|entry| entry.package_full_name.clone())
        .collect::<Vec<_>>();
    dependents.sort();
    dependents.dedup();
    dependents
}

pub fn validate_store_app_removable_with_inventory(
    entry: &StoreAppEntry,
    entries: &[StoreAppEntry],
) -> Result<(), String> {
    validate_store_app_removable(entry)?;
    let dependents = store_app_dependents(&entry.package_full_name, entries);
    if !dependents.is_empty() {
        return Err(format!(
            "package has installed dependents that are not approved for removal: {}",
            dependents.join(", ")
        ));
    }
    Ok(())
}

/// Validate every store package against one inventory snapshot in linear time.
/// Building the reverse-dependency index once avoids rescanning all entries for
/// every rendered package row.
pub fn store_app_removability_index(
    entries: &[StoreAppEntry],
) -> std::collections::HashMap<&str, Result<(), String>> {
    let mut dependents: std::collections::HashMap<&str, std::collections::BTreeSet<&str>> =
        std::collections::HashMap::new();
    for entry in entries {
        for dependency in &entry.dependencies {
            if dependency != &entry.package_full_name {
                dependents
                    .entry(dependency.as_str())
                    .or_default()
                    .insert(entry.package_full_name.as_str());
            }
        }
    }
    entries
        .iter()
        .map(|entry| {
            let result = validate_store_app_removable(entry).and_then(|()| {
                match dependents.get(entry.package_full_name.as_str()) {
                    Some(names) if !names.is_empty() => Err(format!(
                        "package has installed dependents that are not approved for removal: {}",
                        names.iter().copied().collect::<Vec<_>>().join(", ")
                    )),
                    _ => Ok(()),
                }
            });
            (entry.package_full_name.as_str(), result)
        })
        .collect()
}

pub fn order_store_app_removal_batch(
    entries: &[StoreAppEntry],
    selected: &[StoreAppEntry],
) -> Result<Vec<StoreAppEntry>, String> {
    let selected_names = selected
        .iter()
        .map(|entry| entry.package_full_name.clone())
        .collect::<std::collections::BTreeSet<_>>();
    for entry in selected {
        validate_store_app_removable(entry)?;
        let external_dependents = store_app_dependents(&entry.package_full_name, entries)
            .into_iter()
            .filter(|dependent| !selected_names.contains(dependent))
            .collect::<Vec<_>>();
        if !external_dependents.is_empty() {
            return Err(format!(
                "{} has installed dependents outside the approved batch: {}",
                entry.package_full_name,
                external_dependents.join(", ")
            ));
        }
    }

    let mut remaining = selected.to_vec();
    let mut ordered = Vec::new();
    while !remaining.is_empty() {
        let before = remaining.len();
        let mut index = 0usize;
        while index < remaining.len() {
            let candidate = &remaining[index];
            let dependent_still_selected = remaining.iter().any(|other| {
                other.package_full_name != candidate.package_full_name
                    && other
                        .dependencies
                        .iter()
                        .any(|dependency| dependency == &candidate.package_full_name)
            });
            if dependent_still_selected {
                index += 1;
            } else {
                ordered.push(remaining.remove(index));
            }
        }
        if remaining.len() == before {
            return Err("cyclic package dependencies in approved removal batch".into());
        }
    }
    Ok(ordered)
}

#[derive(Clone, Debug, Eq, PartialEq, serde::Serialize, serde::Deserialize)]
pub struct ServiceEntry {
    pub name: String,
    pub display_name: String,
    pub state: String,
    pub start_mode: String,
    pub path_name: Option<String>,
    pub publisher: Option<String>,
    pub start_name: Option<String>,
    pub process_id: Option<u32>,
}

#[derive(Clone, Debug, Eq, PartialEq, serde::Serialize, serde::Deserialize)]
pub struct ScheduledTaskEntry {
    pub task_name: String,
    pub task_path: String,
    pub state: String,
    pub author: Option<String>,
    pub description: Option<String>,
}

fn run_readonly_powershell_json(
    command: &str,
    error_context: &str,
) -> Result<serde_json::Value, String> {
    let output = background_powershell::output(command, &[])
        .map_err(|error| format!("failed to start PowerShell {error_context}: {error}"))?;
    if !output.status.success() {
        return Err(format!(
            "PowerShell {error_context} failed: {}",
            String::from_utf8_lossy(&output.stderr)
        ));
    }
    serde_json::from_slice(&output.stdout)
        .map_err(|error| format!("invalid {error_context} JSON: {error}"))
}

fn json_values(value: serde_json::Value) -> Vec<serde_json::Value> {
    match value {
        serde_json::Value::Array(values) => values,
        serde_json::Value::Null => vec![],
        single => vec![single],
    }
}

fn json_u32(value: &serde_json::Value, key: &str) -> Option<u32> {
    value
        .get(key)
        .and_then(serde_json::Value::as_u64)
        .and_then(|value| u32::try_from(value).ok())
}

fn parse_service_entries_json(value: serde_json::Value) -> Vec<ServiceEntry> {
    let mut entries = json_values(value)
        .iter()
        .filter_map(|value| {
            Some(ServiceEntry {
                name: json_string(value, "Name")?,
                display_name: json_string(value, "DisplayName").unwrap_or_default(),
                state: json_string(value, "State").unwrap_or_default(),
                start_mode: json_string(value, "StartMode").unwrap_or_default(),
                path_name: json_string(value, "PathName"),
                publisher: json_string(value, "Publisher"),
                start_name: json_string(value, "StartName"),
                process_id: json_u32(value, "ProcessId"),
            })
        })
        .collect::<Vec<_>>();
    entries.sort_by_key(|entry| entry.name.to_lowercase());
    entries
}

/// PowerShell writes the task state enum as its number, not its name. Without
/// the name a disabled task looked enabled.
fn scheduled_task_state(value: Option<&serde_json::Value>) -> String {
    match value {
        Some(serde_json::Value::String(name)) => name.clone(),
        Some(serde_json::Value::Number(number)) => match number.as_u64() {
            Some(1) => "Disabled",
            Some(2) => "Queued",
            Some(3) => "Ready",
            Some(4) => "Running",
            _ => "Unknown",
        }
        .into(),
        _ => "Unknown".into(),
    }
}

fn parse_scheduled_task_entries_json(value: serde_json::Value) -> Vec<ScheduledTaskEntry> {
    let mut entries = json_values(value)
        .iter()
        .filter_map(|value| {
            Some(ScheduledTaskEntry {
                task_name: json_string(value, "TaskName")?,
                task_path: json_string(value, "TaskPath").unwrap_or_default(),
                state: scheduled_task_state(value.get("State")),
                author: json_string(value, "Author"),
                description: json_string(value, "Description"),
            })
        })
        .collect::<Vec<_>>();
    entries.sort_by_key(|entry| format!("{}{}", entry.task_path, entry.task_name).to_lowercase());
    entries
}

/// Seconds to add to a UTC time to get the local time then in force, daylight
/// saving included. `None` when Windows can't tell.
pub fn local_offset_seconds(epoch_seconds: u64) -> Option<i64> {
    use windows::Win32::Foundation::{FILETIME, SYSTEMTIME};
    use windows::Win32::System::Time::{
        FileTimeToSystemTime, SystemTimeToFileTime, SystemTimeToTzSpecificLocalTime,
    };

    const UNIX_EPOCH_SECONDS: u64 = 11_644_473_600;
    let ticks = epoch_seconds
        .checked_add(UNIX_EPOCH_SECONDS)?
        .checked_mul(10_000_000)?;
    let universal = FILETIME {
        dwLowDateTime: ticks as u32,
        dwHighDateTime: (ticks >> 32) as u32,
    };
    let (mut system, mut local) = (SYSTEMTIME::default(), SYSTEMTIME::default());
    let mut shifted = FILETIME::default();
    // SAFETY: each pointer refers to a live, correctly typed local for the
    // whole synchronous call. No time zone means the current one.
    unsafe {
        FileTimeToSystemTime(&universal, &mut system).ok()?;
        SystemTimeToTzSpecificLocalTime(None, &system, &mut local).ok()?;
        SystemTimeToFileTime(&local, &mut shifted).ok()?;
    }
    let shifted = (u64::from(shifted.dwHighDateTime) << 32) | u64::from(shifted.dwLowDateTime);
    let shift = i64::try_from(shifted / 10_000_000).ok()?
        - i64::try_from(epoch_seconds + UNIX_EPOCH_SECONDS).ok()?;
    Some(shift)
}

pub fn service_protection_reason(name: &str) -> Option<&'static str> {
    let normalized = name.to_ascii_lowercase();
    let exact = [
        "rpcss",
        "dcomlaunch",
        "eventlog",
        "plugplay",
        "winmgmt",
        "schedule",
        "profsvc",
        "usermanager",
        "cryptsvc",
        "netlogon",
        "samss",
        "securityhealthservice",
    ];
    if exact.contains(&normalized.as_str()) {
        return Some("essential Windows or security service");
    }
    if normalized.starts_with("windefend")
        || normalized.starts_with("msmp")
        || normalized.starts_with("wdnis")
        || normalized.starts_with("sense")
    {
        return Some("Microsoft security service");
    }
    None
}

pub fn scheduled_task_protection_reason(task_path: &str, task_name: &str) -> Option<&'static str> {
    let path = task_path.to_ascii_lowercase();
    let name = task_name.to_ascii_lowercase();
    if path.starts_with(r"\microsoft\windows\") || path.starts_with(r"\microsoft\office\") {
        return Some("Microsoft platform task");
    }
    if name.contains("securityhealth") || name.contains("defender") {
        return Some("Microsoft security task");
    }
    None
}

fn service_executable_path(path_name: &str) -> Option<std::path::PathBuf> {
    let mut value = path_name.trim().trim_matches('"').to_string();
    if value.is_empty() {
        return None;
    }
    value = expand_profile_image_path(&value);
    let lower = value.to_ascii_lowercase();
    if let Some(index) = lower.find(".exe") {
        value.truncate(index + 4);
    } else if let Some(index) = value.find(char::is_whitespace) {
        value.truncate(index);
    }
    let path = std::path::PathBuf::from(value.trim_matches('"'));
    if path.is_file() { Some(path) } else { None }
}

fn utf16_query_string(block: &[u8], query: &str) -> Option<String> {
    use windows_sys::Win32::Storage::FileSystem::VerQueryValueW;
    let query_wide = registry_wide(query);
    let mut value_ptr = std::ptr::null_mut();
    let mut value_len = 0u32;
    // SAFETY: `block` is the live version-information buffer, `query_wide` is
    // null-terminated UTF-16, and both output pointers are valid for the call.
    let ok = unsafe {
        VerQueryValueW(
            block.as_ptr().cast(),
            query_wide.as_ptr(),
            &mut value_ptr,
            &mut value_len,
        )
    };
    if ok == 0 || value_ptr.is_null() || value_len == 0 {
        return None;
    }
    // SAFETY: VerQueryValueW reports `value_len` UTF-16 code units inside the
    // live version-information block for string values. Copy before returning.
    let units = unsafe { std::slice::from_raw_parts(value_ptr.cast::<u16>(), value_len as usize) };
    let end = units
        .iter()
        .position(|unit| *unit == 0)
        .unwrap_or(units.len());
    String::from_utf16(&units[..end]).ok()
}

fn file_version_company_name(path: &std::path::Path) -> Option<String> {
    use windows_sys::Win32::Storage::FileSystem::{
        GetFileVersionInfoSizeW, GetFileVersionInfoW, VerQueryValueW,
    };
    let path_wide = registry_wide(&path.to_string_lossy());
    let mut handle = 0u32;
    // SAFETY: `path_wide` is null-terminated UTF-16 and `handle` is writable.
    let size = unsafe { GetFileVersionInfoSizeW(path_wide.as_ptr(), &mut handle) };
    if size == 0 {
        return None;
    }
    let mut block = vec![0u8; size as usize];
    // SAFETY: `block` is exactly `size` writable bytes and `path_wide` remains
    // valid for the duration of the call.
    if unsafe { GetFileVersionInfoW(path_wide.as_ptr(), handle, size, block.as_mut_ptr().cast()) }
        == 0
    {
        return None;
    }

    let mut languages = vec!["040904b0".to_string()];
    let translation_query = registry_wide(r"\VarFileInfo\Translation");
    let mut translation_ptr = std::ptr::null_mut();
    let mut translation_len = 0u32;
    // SAFETY: pointers are valid as in `utf16_query_string`; the translation
    // output remains borrowed from `block` and is only copied.
    let ok = unsafe {
        VerQueryValueW(
            block.as_ptr().cast(),
            translation_query.as_ptr(),
            &mut translation_ptr,
            &mut translation_len,
        )
    };
    if ok != 0 && !translation_ptr.is_null() && translation_len >= 4 {
        // SAFETY: translation values are at least four bytes inside `block`.
        let bytes = unsafe { std::slice::from_raw_parts(translation_ptr.cast::<u8>(), 4) };
        let language = u16::from_le_bytes([bytes[0], bytes[1]]);
        let codepage = u16::from_le_bytes([bytes[2], bytes[3]]);
        languages.insert(0, format!("{language:04x}{codepage:04x}"));
    }
    languages.into_iter().find_map(|language| {
        utf16_query_string(&block, &format!(r"\StringFileInfo\{language}\CompanyName"))
            .filter(|company| !company.trim().is_empty())
    })
}

fn enrich_startup_publishers(entries: &mut [StartupEntry]) {
    for entry in entries {
        // Startup-folder rows are usually .lnk files: resolve the shortcut
        // target before reading version metadata, otherwise the publisher is
        // the shell-link binary format, which carries none.
        let command_path = if entry.command.to_lowercase().ends_with(".lnk") {
            resolve_shortcut_target(std::path::Path::new(&entry.command))
                .ok()
                .unwrap_or_else(|| entry.command.clone())
        } else {
            entry.command.clone()
        };
        entry.publisher = service_executable_path(&command_path)
            .and_then(|path| file_version_company_name(&path));
    }
}

fn enrich_service_publishers(entries: &mut [ServiceEntry]) {
    fn enrich_chunk(entries: &mut [ServiceEntry]) {
        for entry in entries {
            if entry
                .publisher
                .as_deref()
                .is_some_and(|value| !value.trim().is_empty())
            {
                continue;
            }
            entry.publisher = entry
                .path_name
                .as_deref()
                .and_then(service_executable_path)
                .and_then(|path| file_version_company_name(&path));
        }
    }
    let workers = std::thread::available_parallelism()
        .map(|count| count.get().min(8))
        .unwrap_or(1)
        .min(entries.len());
    if workers <= 1 {
        enrich_chunk(entries);
        return;
    }
    let chunk_size = entries.len().div_ceil(workers);
    std::thread::scope(|scope| {
        for chunk in entries.chunks_mut(chunk_size) {
            scope.spawn(|| enrich_chunk(chunk));
        }
    });
}

#[derive(Clone, Debug, Eq, PartialEq, serde::Serialize, serde::Deserialize)]
pub struct ProcessDetails {
    pub process_id: u32,
    pub name: String,
    pub executable_path: Option<String>,
    pub command_line: Option<String>,
    pub parent_process_id: Option<u32>,
    pub working_set_bytes: Option<u64>,
    pub created_utc: Option<String>,
    pub creation_filetime: Option<u64>,
    pub user: Option<String>,
}

fn json_u64(value: &serde_json::Value, key: &str) -> Option<u64> {
    value.get(key).and_then(serde_json::Value::as_u64)
}

fn parse_process_details_json(value: serde_json::Value) -> Option<ProcessDetails> {
    if value.is_null() {
        return None;
    }
    Some(ProcessDetails {
        process_id: json_u32(&value, "ProcessId")?,
        name: json_string(&value, "Name")?,
        executable_path: json_string(&value, "ExecutablePath"),
        command_line: json_string(&value, "CommandLine"),
        parent_process_id: json_u32(&value, "ParentProcessId"),
        working_set_bytes: json_u64(&value, "WorkingSetBytes"),
        created_utc: json_string(&value, "CreatedUtc"),
        creation_filetime: None,
        user: json_string(&value, "User"),
    })
}

pub fn process_details(process_id: u32) -> Result<Option<ProcessDetails>, String> {
    let command = format!(
        r#"$process = Get-CimInstance Win32_Process -Filter 'ProcessId = {process_id}' -ErrorAction Stop | Select-Object -First 1; if ($null -eq $process) {{ 'null' }} else {{ $owner = $null; try {{ $owner = Invoke-CimMethod -InputObject $process -MethodName GetOwner -ErrorAction Stop }} catch {{ }}; $ownerName = $null; if ($null -ne $owner -and $owner.ReturnValue -eq 0 -and $owner.User) {{ if ($owner.Domain) {{ $ownerName = ([string]$owner.Domain) + [char]92 + ([string]$owner.User) }} else {{ $ownerName = [string]$owner.User }} }}; [pscustomobject]@{{ ProcessId = [uint32]$process.ProcessId; Name = [string]$process.Name; ExecutablePath = [string]$process.ExecutablePath; CommandLine = [string]$process.CommandLine; ParentProcessId = [uint32]$process.ParentProcessId; WorkingSetBytes = [uint64]$process.WorkingSetSize; CreatedUtc = if ($process.CreationDate) {{ $process.CreationDate.ToUniversalTime().ToString('o') }} else {{ $null }}; User = $ownerName }} | ConvertTo-Json -Compress }}"#
    );
    let value = run_readonly_powershell_json(&command, "process details")?;
    Ok(parse_process_details_json(value).map(|mut details| {
        details.creation_filetime =
            process_identity(process_id).map(|identity| identity.creation_filetime);
        details
    }))
}

pub fn enumerate_services() -> Result<Vec<ServiceEntry>, String> {
    let value = run_readonly_powershell_json(
        "Get-CimInstance Win32_Service | Select-Object Name,DisplayName,State,StartMode,PathName,StartName,ProcessId | ConvertTo-Json -Compress",
        "service inventory",
    )?;
    let mut entries = parse_service_entries_json(value);
    enrich_service_publishers(&mut entries);
    Ok(entries)
}

pub fn enumerate_services_and_tasks() -> Result<(Vec<ServiceEntry>, Vec<ScheduledTaskEntry>), String>
{
    let value = run_readonly_powershell_json(
        r#"[pscustomobject]@{ services = @(Get-CimInstance Win32_Service | Select-Object Name,DisplayName,State,StartMode,PathName,StartName,ProcessId); tasks = @(Get-ScheduledTask | Select-Object TaskName,TaskPath,State,Author,Description) } | ConvertTo-Json -Compress -Depth 5"#,
        "service and scheduled task inventory",
    )?;
    let mut services = value
        .get("services")
        .cloned()
        .map(parse_service_entries_json)
        .unwrap_or_default();
    enrich_service_publishers(&mut services);
    let tasks = value
        .get("tasks")
        .cloned()
        .map(parse_scheduled_task_entries_json)
        .unwrap_or_default();
    Ok((services, tasks))
}

pub fn enumerate_scheduled_tasks() -> Result<Vec<ScheduledTaskEntry>, String> {
    let value = run_readonly_powershell_json(
        "Get-ScheduledTask | Select-Object TaskName,TaskPath,State,Author,Description | ConvertTo-Json -Compress",
        "scheduled task inventory",
    )?;
    Ok(parse_scheduled_task_entries_json(value))
}

pub(crate) fn parse_store_apps_json(bytes: &[u8]) -> Result<Vec<StoreAppEntry>, String> {
    let value: serde_json::Value =
        serde_json::from_slice(bytes).map_err(|error| format!("invalid package JSON: {error}"))?;
    let values = match value {
        serde_json::Value::Array(values) => values,
        serde_json::Value::Null => vec![],
        single => vec![single],
    };
    let mut entries = values
        .iter()
        .map(|value| {
            let install_location = json_string(value, "InstallLocation");
            let system_app = install_location
                .as_deref()
                .map(crate::is_system_apps_install_path)
                .unwrap_or(false);
            Ok(StoreAppEntry {
                name: json_string(value, "Name").unwrap_or_default(),
                display_name: String::new(),
                package_full_name: json_string(value, "PackageFullName").unwrap_or_default(),
                version: json_string(value, "Version").unwrap_or_default(),
                publisher: json_string(value, "Publisher").unwrap_or_default(),
                install_location,
                framework: json_bool(value, "IsFramework"),
                resource_package: json_bool(value, "IsResourcePackage"),
                non_removable: json_bool(value, "NonRemovable"),
                system_app,
                signature_kind: value
                    .get("SignatureKind")
                    .and_then(serde_json::Value::as_u64)
                    .unwrap_or_default() as u32,
                dependencies: json_string_array(value, "Dependencies"),
                package_family_name: String::new(),
                architecture: String::new(),
                publisher_id: String::new(),
                resource_id: String::new(),
                bundle: false,
                optional: false,
                development_mode: false,
                status_ok: None,
                status_details: Vec::new(),
                non_removable_known: value
                    .get("NonRemovable")
                    .and_then(serde_json::Value::as_bool)
                    .is_some(),
            })
        })
        .collect::<Result<Vec<_>, String>>()?;
    entries.retain(|entry| !entry.package_full_name.is_empty());
    entries.sort_by_key(|entry| entry.name.to_lowercase());
    Ok(entries)
}

fn json_string_array(value: &serde_json::Value, key: &str) -> Vec<String> {
    match value.get(key) {
        Some(serde_json::Value::Array(values)) => values
            .iter()
            .filter_map(serde_json::Value::as_str)
            .map(str::to_string)
            .collect(),
        Some(serde_json::Value::String(value)) => vec![value.clone()],
        _ => Vec::new(),
    }
}

fn json_string(value: &serde_json::Value, key: &str) -> Option<String> {
    value
        .get(key)
        .and_then(serde_json::Value::as_str)
        .map(str::to_string)
        .filter(|text| !text.is_empty())
}

fn json_bool(value: &serde_json::Value, key: &str) -> bool {
    value
        .get(key)
        .and_then(serde_json::Value::as_bool)
        .unwrap_or(false)
}

pub use wcleaner_core::windows_tools::{
    WindowsToolLaunchInvocation, WindowsToolLaunchSpec, WindowsToolProbeRecord, WindowsToolSpec,
    WindowsToolStatus,
};

pub fn windows_tools_catalog() -> Vec<WindowsToolSpec> {
    wcleaner_core::windows_tools::builtin_windows_tools_catalog().to_vec()
}

pub fn windows_product_name() -> Option<String> {
    LOCAL_MACHINE
        .open(r"SOFTWARE\Microsoft\Windows NT\CurrentVersion")
        .and_then(|key| key.get_string("ProductName"))
        .ok()
}

pub fn windows_product_type() -> Option<String> {
    LOCAL_MACHINE
        .open(r"SYSTEM\CurrentControlSet\Control\ProductOptions")
        .and_then(|key| key.get_string("ProductType"))
        .ok()
}

pub fn is_windows_server() -> bool {
    windows_product_type()
        .map(|product_type| {
            matches!(
                product_type.to_ascii_lowercase().as_str(),
                "servernt" | "lanmannt"
            )
        })
        .or_else(|| windows_product_name().map(|name| name.to_ascii_lowercase().contains("server")))
        .unwrap_or(false)
}

fn native_machine_type() -> Option<u16> {
    use windows_sys::Win32::System::LibraryLoader::{GetModuleHandleW, GetProcAddress};
    use windows_sys::Win32::System::Threading::GetCurrentProcess;
    type IsWow64Process2 = unsafe extern "system" fn(
        windows_sys::Win32::Foundation::HANDLE,
        *mut u16,
        *mut u16,
    ) -> i32;
    // SAFETY: kernel32 stays loaded. The optional export has the documented
    // IsWow64Process2 ABI and both output pointers remain valid for the call.
    unsafe {
        let kernel = GetModuleHandleW(windows_sys::w!("kernel32.dll"));
        if kernel.is_null() {
            return None;
        }
        let function = GetProcAddress(kernel, windows_sys::s!("IsWow64Process2"))?;
        let query: IsWow64Process2 = std::mem::transmute(function);
        let mut process = 0;
        let mut native = 0;
        (query(GetCurrentProcess(), &mut process, &mut native) != 0).then_some(native)
    }
}

fn windows_os_architecture() -> String {
    static ARCHITECTURE: std::sync::LazyLock<String> =
        std::sync::LazyLock::new(resolve_windows_os_architecture);
    ARCHITECTURE.clone()
}

fn resolve_windows_os_architecture() -> String {
    // GetNativeSystemInfo can report AMD64 to an emulated x64 process.
    if let Some(machine) = native_machine_type() {
        return match machine {
            0xaa64 => "arm64".into(),
            0x8664 => "x86_64".into(),
            0x014c => "x86".into(),
            0x01c4 => "arm".into(),
            other => format!("unknown-{other}"),
        };
    }

    use windows::Win32::System::SystemInformation::{
        GetNativeSystemInfo, PROCESSOR_ARCHITECTURE_AMD64, PROCESSOR_ARCHITECTURE_ARM,
        PROCESSOR_ARCHITECTURE_ARM64, PROCESSOR_ARCHITECTURE_INTEL, SYSTEM_INFO,
    };

    let mut info = SYSTEM_INFO::default();
    // SAFETY: `info` is a valid, exclusively owned output struct for the duration
    // of the call; GetNativeSystemInfo fully initializes the processor fields.
    unsafe { GetNativeSystemInfo(&mut info as *mut SYSTEM_INFO) };
    // SAFETY: after GetNativeSystemInfo returns, the active union member is the
    // architecture/reserved pair documented for SYSTEM_INFO.
    let architecture = unsafe { info.Anonymous.Anonymous }.wProcessorArchitecture;
    if architecture == PROCESSOR_ARCHITECTURE_AMD64 {
        "x86_64".into()
    } else if architecture == PROCESSOR_ARCHITECTURE_INTEL {
        "x86".into()
    } else if architecture == PROCESSOR_ARCHITECTURE_ARM64 {
        "arm64".into()
    } else if architecture == PROCESSOR_ARCHITECTURE_ARM {
        "arm".into()
    } else {
        format!("unknown-{}", architecture.0)
    }
}

pub fn windows_tools_host_platform() -> wcleaner_core::windows_tools::WindowsToolsHostPlatform {
    let version = os_version();
    wcleaner_core::windows_tools::WindowsToolsHostPlatform {
        product_name: windows_product_name(),
        major_version: version.map(|version| version.major),
        minor_version: version.map(|version| version.minor),
        build_number: version.map(|version| version.build),
        // Native operating-system image architecture, not the architecture of
        // a possible WOW64 process. The reference matrix depends on this
        // distinction for x86 versus x64 evidence.
        architecture: windows_os_architecture(),
        process_architecture: std::env::consts::ARCH.into(),
        server: is_windows_server(),
    }
}

fn system_windows_directory() -> Option<std::path::PathBuf> {
    static DIRECTORY: std::sync::LazyLock<Option<std::path::PathBuf>> =
        std::sync::LazyLock::new(resolve_system_windows_directory);
    DIRECTORY.clone()
}

fn resolve_system_windows_directory() -> Option<std::path::PathBuf> {
    use windows::Win32::System::SystemInformation::GetSystemWindowsDirectoryW;
    let mut buffer = vec![0u16; 1024];
    // SAFETY: `buffer` is a valid writable UTF-16 buffer whose length is passed
    // exactly. On success the API returns the number of characters excluding NUL.
    let mut length = unsafe { GetSystemWindowsDirectoryW(Some(buffer.as_mut_slice())) } as usize;
    if length >= buffer.len() {
        buffer.resize(length + 1, 0);
        // SAFETY: the resized buffer is valid for exactly its passed length.
        length = unsafe { GetSystemWindowsDirectoryW(Some(buffer.as_mut_slice())) } as usize;
    }
    if length == 0 || length >= buffer.len() {
        return None;
    }
    buffer.truncate(length);
    String::from_utf16(&buffer)
        .ok()
        .map(std::path::PathBuf::from)
}

fn system_tools_directory() -> Option<std::path::PathBuf> {
    let windows_directory = system_windows_directory()?;
    // A 32-bit process on 64-bit Windows is redirected away from System32.
    // Sysnative is the documented virtual view of the native 64-bit System32
    // directory from exactly that WOW64 case; outside it, use System32.
    let wow64_on_x64 = std::env::consts::ARCH == "x86" && windows_os_architecture() == "x86_64";
    Some(windows_directory.join(if wow64_on_x64 {
        "Sysnative"
    } else {
        "System32"
    }))
}

fn replace_builtin_system32_directory(
    normalized: &str,
    replacement: &std::path::Path,
) -> Option<String> {
    let lower = normalized.to_ascii_lowercase();
    let system32_prefix = r"c:\windows\system32\";
    if !lower.starts_with(system32_prefix) {
        return None;
    }
    let suffix = normalized.get(system32_prefix.len()..)?;
    Some(replacement.join(suffix).display().to_string())
}

fn localize_builtin_windows_program_path(path: &str) -> String {
    let normalized = path.replace('/', "\\");
    if let Some(tools_directory) = system_tools_directory()
        && let Some(localized) = replace_builtin_system32_directory(&normalized, &tools_directory)
    {
        return localized;
    }
    let lower = normalized.to_ascii_lowercase();
    let windows_prefix = r"c:\windows\";
    if lower.starts_with(windows_prefix) {
        let Some(windows_directory) = system_windows_directory() else {
            return path.to_string();
        };
        let Some(suffix) = normalized.get(windows_prefix.len()..) else {
            return path.to_string();
        };
        return windows_directory.join(suffix).display().to_string();
    }
    path.to_string()
}

fn localize_builtin_windows_child_argument_path(path: &str) -> String {
    let normalized = path.replace('/', "\\");
    if let Some(windows_directory) = system_windows_directory() {
        // `Sysnative` is a virtual alias interpreted by the WOW64 launcher
        // process, not by the native child after it starts. Passing it inside
        // an .msc/.cpl argument would make a native mmc.exe/control.exe look
        // for a directory that does not exist in its own view. Keep child-visible
        // paths anchored to the physical native System32 directory even when
        // the executable itself had to be resolved through Sysnative.
        let physical_system32 = windows_directory.join("System32");
        if let Some(localized) = replace_builtin_system32_directory(&normalized, &physical_system32)
        {
            return localized;
        }
        let lower = normalized.to_ascii_lowercase();
        let windows_prefix = r"c:\windows\";
        if lower.starts_with(windows_prefix) {
            let Some(suffix) = normalized.get(windows_prefix.len()..) else {
                return path.to_string();
            };
            return windows_directory.join(suffix).display().to_string();
        }
    }
    path.to_string()
}

fn localize_builtin_windows_tool_spec(mut spec: WindowsToolSpec) -> WindowsToolSpec {
    if spec.origin == wcleaner_core::windows_tools::WindowsToolOrigin::Builtin {
        spec.program = localize_builtin_windows_program_path(&spec.program);
        spec.arguments = spec
            .arguments
            .iter()
            .map(|argument| localize_builtin_windows_child_argument_path(argument))
            .collect();
    }
    spec
}

fn system32_aware_file_exists(path: &std::path::Path) -> bool {
    let wow64_on_x64 = std::env::consts::ARCH == "x86" && windows_os_architecture() == "x86_64";
    if wow64_on_x64
        && let Some(windows_directory) = system_windows_directory()
        && let Some(tools_directory) = system_tools_directory()
    {
        let physical_system32 = windows_directory.join("System32");
        let physical_prefix = format!(
            "{}\\",
            physical_system32.display().to_string().replace('/', "\\")
        )
        .to_ascii_lowercase();
        let normalized = path.display().to_string().replace('/', "\\");
        if normalized
            .to_ascii_lowercase()
            .starts_with(&physical_prefix)
            && let Some(suffix) = normalized.get(physical_prefix.len()..)
        {
            return tools_directory.join(suffix).is_file();
        }
    }
    path.is_file()
}

fn windows_tool_files_exist(spec: &WindowsToolSpec) -> bool {
    if spec.origin == wcleaner_core::windows_tools::WindowsToolOrigin::Custom {
        return std::path::Path::new(&spec.program).is_file();
    }
    if system_windows_directory().is_none() {
        return false;
    }
    if !system32_aware_file_exists(std::path::Path::new(&spec.program)) {
        return false;
    }
    spec.arguments.iter().all(|argument| {
        let lower = argument.to_ascii_lowercase();
        let management_file = lower.ends_with(".msc") || lower.ends_with(".cpl");
        if !management_file {
            return true;
        }
        let path = std::path::Path::new(argument);
        if path.is_absolute() {
            return system32_aware_file_exists(path);
        }
        system_tools_directory()
            .map(|tools_directory| tools_directory.join(argument).is_file())
            .unwrap_or(false)
    })
}

struct WindowsLibraryDataHandle {
    module: windows_sys::Win32::Foundation::HMODULE,
}

impl Drop for WindowsLibraryDataHandle {
    fn drop(&mut self) {
        if !self.module.is_null() {
            // SAFETY: `module` is an owned handle returned by LoadLibraryExW
            // and is closed exactly once here.
            unsafe {
                windows_sys::Win32::Foundation::FreeLibrary(self.module);
            }
        }
    }
}

fn embedded_executable_manifest(program: &str) -> Result<Option<Vec<u8>>, String> {
    use windows_sys::Win32::System::LibraryLoader::{
        FindResourceW, LOAD_LIBRARY_AS_DATAFILE_EXCLUSIVE, LOAD_LIBRARY_AS_IMAGE_RESOURCE,
        LoadLibraryExW, LoadResource, LockResource, SizeofResource,
    };
    use windows_sys::Win32::UI::WindowsAndMessaging::{
        CREATEPROCESS_MANIFEST_RESOURCE_ID, RT_MANIFEST,
    };

    let program_wide = registry_wide(program);
    // SAFETY: `program_wide` is a valid null-terminated UTF-16 buffer for the
    // duration of the call. Exclusive image-resource loading maps the file for
    // resource reads without running executable code, DllMain, or dependent
    // modules from the inspected program.
    let module = unsafe {
        LoadLibraryExW(
            program_wide.as_ptr(),
            std::ptr::null_mut(),
            LOAD_LIBRARY_AS_DATAFILE_EXCLUSIVE | LOAD_LIBRARY_AS_IMAGE_RESOURCE,
        )
    };
    if module.is_null() {
        // SAFETY: called immediately after the failed LoadLibraryExW before
        // another Windows API call can overwrite the thread error state.
        let error = unsafe { windows_sys::Win32::Foundation::GetLastError() };
        return Err(std::io::Error::from_raw_os_error(error as i32).to_string());
    }
    let module = WindowsLibraryDataHandle { module };
    let resource_name = CREATEPROCESS_MANIFEST_RESOURCE_ID as u16 as windows_sys::core::PCWSTR;
    // SAFETY: the module handle is valid and both resource identifiers are
    // integer resources encoded in the documented MAKEINTRESOURCE form.
    let resource = unsafe { FindResourceW(module.module, resource_name, RT_MANIFEST) };
    if resource.is_null() {
        return Ok(None);
    }
    // SAFETY: the module and resource handles are valid for these calls. The
    // returned resource memory remains valid until the module handle is freed,
    // and it is copied before `module` is dropped.
    unsafe {
        let size = SizeofResource(module.module, resource);
        let data = LoadResource(module.module, resource);
        if size == 0 || data.is_null() {
            return Err("embedded application manifest resource could not be loaded".into());
        }
        if size > 1024 * 1024 {
            return Err(
                "embedded application manifest resource exceeds the 1 MiB validation limit".into(),
            );
        }
        let pointer = LockResource(data);
        if pointer.is_null() {
            return Err("embedded application manifest resource could not be locked".into());
        }
        let bytes = std::slice::from_raw_parts(pointer.cast::<u8>(), size as usize).to_vec();
        Ok(Some(bytes))
    }
}

fn xml_local_name(name: &str) -> &str {
    name.rsplit(':').next().unwrap_or(name)
}

fn manifest_text_requests_elevation(manifest: &str) -> Result<bool, String> {
    let manifest = manifest
        .trim_start_matches('\u{feff}')
        .trim_end_matches('\0');
    let document = roxmltree::Document::parse(manifest)
        .map_err(|error| format!("application manifest is not valid XML: {error}"))?;
    for node in document.descendants().filter(roxmltree::Node::is_element) {
        match xml_local_name(node.tag_name().name()) {
            "requestedExecutionLevel" => {
                let level = node.attribute("level").unwrap_or_default();
                if level.eq_ignore_ascii_case("requireAdministrator")
                    || level.eq_ignore_ascii_case("highestAvailable")
                {
                    return Ok(true);
                }
            }
            "autoElevate"
                if node
                    .text()
                    .unwrap_or_default()
                    .trim()
                    .eq_ignore_ascii_case("true") =>
            {
                return Ok(true);
            }
            _ => {}
        }
    }
    Ok(false)
}

fn executable_manifest_requests_elevation(program: &str) -> Result<bool, String> {
    let mut manifests = Vec::new();
    if let Some(embedded) = embedded_executable_manifest(program)? {
        manifests.push(
            String::from_utf8(embedded)
                .map_err(|error| format!("embedded application manifest is not UTF-8: {error}"))?,
        );
    }
    let external = std::path::PathBuf::from(format!("{program}.manifest"));
    if external.is_file() {
        use std::io::Read;
        let file = std::fs::File::open(&external).map_err(|error| {
            format!(
                "failed to open external application manifest {}: {error}",
                external.display()
            )
        })?;
        let mut bytes = Vec::new();
        file.take(1024 * 1024 + 1)
            .read_to_end(&mut bytes)
            .map_err(|error| {
                format!(
                    "failed to read external application manifest {}: {error}",
                    external.display()
                )
            })?;
        if bytes.len() > 1024 * 1024 {
            return Err(format!(
                "external application manifest {} exceeds the 1 MiB validation limit",
                external.display()
            ));
        }
        let external_text = String::from_utf8(bytes).map_err(|error| {
            format!(
                "external application manifest {} is not UTF-8: {error}",
                external.display()
            )
        })?;
        manifests.push(external_text);
    }
    for manifest in &manifests {
        if manifest_text_requests_elevation(manifest)? {
            return Ok(true);
        }
    }
    Ok(false)
}

/// Returns the reason a custom executable cannot be used as an unelevated
/// custom tool. Missing executables are handled separately as availability
/// evidence because users may define a tool before installing its target.
pub fn custom_windows_tool_elevation_rejection(program: &str) -> Option<String> {
    if !std::path::Path::new(program).is_file() {
        return None;
    }
    match executable_manifest_requests_elevation(program) {
        Ok(true) => Some(
            "custom tool executable requests or auto-acquires elevation; custom tools are limited to unelevated invocations"
                .into(),
        ),
        Ok(false) => None,
        Err(error) => Some(format!(
            "custom tool executable manifest could not be validated for elevation behavior: {error}"
        )),
    }
}

fn windows_tool_status_for_spec(
    spec: WindowsToolSpec,
    host: &wcleaner_core::windows_tools::WindowsToolsHostPlatform,
) -> WindowsToolStatus {
    let spec = localize_builtin_windows_tool_spec(spec);
    let files_exist = windows_tool_files_exist(&spec);
    let mut status = wcleaner_core::windows_tools::evaluate_windows_tool(&spec, host, files_exist);
    if status.spec.origin == wcleaner_core::windows_tools::WindowsToolOrigin::Custom
        && files_exist
        && let Some(rejection) = custom_windows_tool_elevation_rejection(&status.spec.program)
    {
        status.available = false;
        status.availability_detail = rejection;
    }
    status
}

pub fn builtin_windows_tools_status() -> Vec<WindowsToolStatus> {
    let host = windows_tools_host_platform();
    windows_tools_catalog()
        .into_iter()
        .map(|spec| windows_tool_status_for_spec(spec, &host))
        .collect()
}

/// Strict status inventory: all 22 built-in tools plus valid custom tools.
/// A malformed custom-tool store is an error rather than silently hiding user
/// configuration or guessing its contents.
pub fn windows_tools_status() -> Result<Vec<WindowsToolStatus>, String> {
    let host = windows_tools_host_platform();
    let mut specs = windows_tools_catalog();
    if let Some(path) = wcleaner_core::windows_tools::custom_windows_tools_path() {
        let custom = wcleaner_core::windows_tools::load_custom_windows_tools(&path)?;
        specs.extend(
            custom
                .iter()
                .map(wcleaner_core::windows_tools::custom_windows_tool_spec),
        );
    }
    Ok(specs
        .into_iter()
        .map(|spec| windows_tool_status_for_spec(spec, &host))
        .collect())
}

/// Desktop-facing degradation path: built-ins remain usable if the optional
/// custom-tool store is malformed, and the error is surfaced separately.
pub fn windows_tools_status_or_builtin() -> (Vec<WindowsToolStatus>, Option<String>) {
    match windows_tools_status() {
        Ok(tools) => (tools, None),
        Err(error) => (builtin_windows_tools_status(), Some(error)),
    }
}

pub fn resolve_windows_tool_launch(
    launch_spec: &WindowsToolLaunchSpec,
) -> Result<(WindowsToolStatus, WindowsToolLaunchInvocation), String> {
    let launch_spec =
        wcleaner_core::windows_tools::normalize_windows_tool_launch_spec(launch_spec)?;
    let tools = windows_tools_status()?;
    resolve_windows_tool_launch_in(&tools, &launch_spec)
}

pub fn resolve_builtin_windows_tool_launch(
    launch_spec: &WindowsToolLaunchSpec,
) -> Result<(WindowsToolStatus, WindowsToolLaunchInvocation), String> {
    let launch_spec =
        wcleaner_core::windows_tools::normalize_windows_tool_launch_spec(launch_spec)?;
    let tools = builtin_windows_tools_status();
    resolve_windows_tool_launch_in(&tools, &launch_spec)
}

fn resolve_windows_tool_launch_in(
    tools: &[WindowsToolStatus],
    launch_spec: &WindowsToolLaunchSpec,
) -> Result<(WindowsToolStatus, WindowsToolLaunchInvocation), String> {
    let status = tools
        .iter()
        .find(|status| status.spec.id == launch_spec.tool_id)
        .cloned()
        .ok_or_else(|| "unknown Windows tool id".to_string())?;
    let invocation =
        wcleaner_core::windows_tools::resolve_windows_tool_launch(&status.spec, launch_spec)?;
    Ok((status, invocation))
}

#[derive(Clone, Debug, Eq, PartialEq, serde::Serialize)]
pub struct WindowsToolProcessLaunch {
    pub process_id: u32,
    pub detail: String,
}

// Quote one Windows argv element. Backslashes double before a closing
// quote and before an escaped literal quote.
fn append_tool_argument(line: &mut String, argument: &str) {
    if !argument.is_empty() && !argument.contains([' ', '\t', '"']) {
        line.push(' ');
        line.push_str(argument);
        return;
    }
    line.push_str(" \"");
    let mut slashes = 0;
    for ch in argument.chars() {
        if ch == '\\' {
            slashes += 1;
            continue;
        }
        let count = if ch == '"' { slashes * 2 + 1 } else { slashes };
        line.extend(std::iter::repeat_n('\\', count));
        line.push(ch);
        slashes = 0;
    }
    line.extend(std::iter::repeat_n('\\', slashes * 2));
    line.push('"');
}

fn console_tool_command(invocation: &WindowsToolLaunchInvocation) -> (String, String) {
    let mut inner = format!("\"{}\"", invocation.program);
    for argument in &invocation.arguments {
        append_tool_argument(&mut inner, argument);
    }
    let builtin = wcleaner_core::windows_tools::builtin_windows_tools_catalog()
        .iter()
        .any(|spec| spec.id == invocation.tool_id && spec.console_backed);
    if !builtin {
        return (invocation.program.clone(), inner);
    }
    // Built-in console tools like ipconfig exit immediately. Keep the new
    // console alive with the fixed command shell so the user can read output
    // instead of losing it with the window. Custom tools stay direct argv.
    let cmd = system_tools_directory()
        .unwrap_or_else(|| std::path::PathBuf::from(r"C:\Windows\System32"))
        .join("cmd.exe")
        .display()
        .to_string();
    let line = format!("\"{cmd}\" /d /k \"{inner}\"");
    (cmd, line)
}

fn start_console_tool(
    invocation: &WindowsToolLaunchInvocation,
    directory: Option<&str>,
) -> std::io::Result<u32> {
    use windows_sys::Win32::Foundation::CloseHandle;
    use windows_sys::Win32::System::Threading::{
        CREATE_NEW_CONSOLE, CreateProcessW, PROCESS_INFORMATION, STARTUPINFOW,
    };

    let (program_path, line) = console_tool_command(invocation);
    if line.contains('\0') {
        return Err(std::io::ErrorKind::InvalidInput.into());
    }
    let program = wide_null(&program_path);
    let mut command = wide_null(&line);
    let directory = directory.map(wide_null);
    // Leave STARTF_USESTDHANDLES unset so Windows supplies the new console's
    // streams, even when the launcher itself writes JSON to a pipe.
    let startup = STARTUPINFOW {
        cb: std::mem::size_of::<STARTUPINFOW>() as u32,
        ..Default::default()
    };
    let mut process = PROCESS_INFORMATION::default();
    // SAFETY: all strings are terminated and live through the call. The command
    // buffer is writable and the output handles are owned only on success.
    unsafe {
        if CreateProcessW(
            program.as_ptr(),
            command.as_mut_ptr(),
            std::ptr::null(),
            std::ptr::null(),
            0,
            CREATE_NEW_CONSOLE,
            std::ptr::null(),
            directory
                .as_ref()
                .map_or(std::ptr::null(), |dir| dir.as_ptr()),
            &startup,
            &mut process,
        ) == 0
        {
            return Err(std::io::Error::last_os_error());
        }
        CloseHandle(process.hThread);
        CloseHandle(process.hProcess);
    }
    Ok(process.dwProcessId)
}

pub fn spawn_windows_tool_invocation(
    invocation: &WindowsToolLaunchInvocation,
) -> Result<WindowsToolProcessLaunch, String> {
    let mut directory = None;
    if invocation.tool_id == "check-disk" && invocation.check_disk_volume.is_none() {
        // chkdsk without an explicit volume inspects the current volume. Anchor
        // that documented default to the resolved Windows system volume instead
        // of leaking whichever working directory the caller or elevated worker
        // happened to have. Use the volume root rather than the System32 or
        // virtual Sysnative directory itself.
        let bytes = invocation.program.as_bytes();
        if bytes.len() >= 3
            && bytes[0].is_ascii_alphabetic()
            && bytes[1] == b':'
            && matches!(bytes[2], b'\\' | b'/')
        {
            directory = Some(format!("{}:\\", (bytes[0] as char).to_ascii_uppercase()));
        } else {
            return Err("could not resolve Windows system volume for Check Disk".into());
        }
    }
    let process_id = if invocation.console_backed {
        start_console_tool(invocation, directory.as_deref())
    } else {
        use std::process::Stdio;
        std::process::Command::new(&invocation.program)
            .args(&invocation.arguments)
            .stdin(Stdio::null())
            .stdout(Stdio::null())
            .stderr(Stdio::null())
            .spawn()
            .map(|child| child.id())
    }
    .map_err(|error| format!("failed to launch Windows tool: {error}"))?;
    Ok(WindowsToolProcessLaunch {
        process_id,
        detail: "process started; external tool completion was not evaluated".into(),
    })
}

fn repair_result_for_invocation(invocation: &WindowsToolLaunchInvocation) -> &'static str {
    if invocation.repair_capable {
        "not_evaluated_launch_is_not_repair_completion"
    } else {
        "not_applicable_no_repair_semantics"
    }
}

/// Worker-side execution for the typed privileged operation. The request
/// carries only a tool id and typed Check Disk options; the executable path
/// and baseline arguments are reloaded from the built-in catalog here. Custom
/// tools are deliberately rejected so this can never become an elevated
/// arbitrary-command service.
pub fn launch_windows_tool_from_privileged_spec(
    launch_spec: &WindowsToolLaunchSpec,
) -> Result<serde_json::Value, String> {
    let (status, invocation) = resolve_builtin_windows_tool_launch(launch_spec)?;
    if !invocation.requires_elevation {
        return Err(
            "typed elevated Windows tool launch is limited to catalog tools marked as requiring elevation"
                .into(),
        );
    }
    if !status.available {
        return Err(status.availability_detail);
    }
    let process = spawn_windows_tool_invocation(&invocation)?;
    Ok(serde_json::json!({
        "windows_tool_launch": {
            "tool_id": invocation.tool_id,
            "process_id": process.process_id,
            "launch_result": "process_start_succeeded",
            "elevation_brokered": true,
            "repair_completed": false,
            "repair_result": repair_result_for_invocation(&invocation),
            "detail": process.detail,
            "completion_behavior": invocation.completion_behavior,
            "note": "process launch only; scan, cleanup, repair, restoration, and completion are separate"
        }
    }))
}

fn windows_tools_epoch_seconds() -> u64 {
    std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .map(|duration| duration.as_secs())
        .unwrap_or_default()
}

pub fn windows_tools_platform_matrix() -> Result<serde_json::Value, String> {
    Ok(windows_tools_platform_matrix_with_probe_records(
        &windows_tools_status()?,
        &[],
    ))
}

pub fn windows_tools_platform_matrix_with_probe_records(
    tools: &[WindowsToolStatus],
    probe_records: &[WindowsToolProbeRecord],
) -> serde_json::Value {
    wcleaner_core::windows_tools::build_windows_tools_platform_matrix(
        &windows_tools_host_platform(),
        tools,
        probe_records,
        windows_tools_epoch_seconds(),
    )
}

/// Modal confirmation used by the interactive desktop before launching a
/// state-changing tool. Returns false when the user declines. This function
/// never launches anything itself.
pub fn confirm_windows_tool_state_change(name: &str, side_effect: &str) -> bool {
    use windows_sys::Win32::UI::WindowsAndMessaging::{
        IDYES, MB_DEFBUTTON2, MB_ICONWARNING, MB_YESNO, MessageBoxW,
    };
    let message = format!(
        "{name} can change system state.

Side effect: {side_effect}

Launch only starts the Windows tool; it does not mean a repair completed. Continue?"
    )
    .encode_utf16()
    .chain(std::iter::once(0))
    .collect::<Vec<_>>();
    let caption = format!("WCleaner - {name}")
        .encode_utf16()
        .chain(std::iter::once(0))
        .collect::<Vec<_>>();
    // SAFETY: both pointers reference valid null-terminated UTF-16 buffers that
    // outlive the synchronous MessageBoxW call, and a null owner is valid here.
    let response = unsafe {
        MessageBoxW(
            std::ptr::null_mut(),
            message.as_ptr(),
            caption.as_ptr(),
            MB_YESNO | MB_ICONWARNING | MB_DEFBUTTON2,
        )
    };
    response == IDYES
}

#[derive(Clone, Debug, Eq, PartialEq, serde::Serialize)]
pub struct OfficeVersionSupport {
    pub office_version: String,
    pub release_label: String,
    pub file_mru_layout_supported: bool,
    pub support_detail: String,
}

fn office_version_support_entry(
    office_version: &str,
    release_label: &str,
    file_mru_layout_supported: bool,
    support_detail: &str,
) -> OfficeVersionSupport {
    OfficeVersionSupport {
        office_version: office_version.into(),
        release_label: release_label.into(),
        file_mru_layout_supported,
        support_detail: support_detail.into(),
    }
}

pub fn office_version_support_matrix() -> Vec<OfficeVersionSupport> {
    vec![
        office_version_support_entry(
            "10.0",
            "Office XP",
            false,
            "legacy Office layout is inventoried only; its MRU format is not validated for cleanup",
        ),
        office_version_support_entry(
            "11.0",
            "Office 2003",
            false,
            "legacy Office layout is inventoried only; its MRU format is not validated for cleanup",
        ),
        office_version_support_entry(
            "12.0",
            "Office 2007",
            true,
            "File MRU layout is in cleaner scope; real-application validation is still required",
        ),
        office_version_support_entry(
            "14.0",
            "Office 2010",
            true,
            "File MRU layout is in cleaner scope; real-application validation is still required",
        ),
        office_version_support_entry(
            "15.0",
            "Office 2013",
            true,
            "File MRU layout is in cleaner scope; real-application validation is still required",
        ),
        office_version_support_entry(
            "16.0",
            "Office 2016/2019/2021/2024/Microsoft 365",
            true,
            "File MRU and account-scoped User MRU layouts are in cleaner scope; real-application validation is still required",
        ),
    ]
}

fn office_version_support(office_version: &str) -> OfficeVersionSupport {
    office_version_support_matrix()
        .into_iter()
        .find(|entry| entry.office_version == office_version)
        .unwrap_or_else(|| {
            office_version_support_entry(
                office_version,
                "unrecognized Office version",
                false,
                "unrecognized Office versions are inventoried only and are never cleaned by default",
            )
        })
}

pub fn office_supported_mru_applications() -> &'static [&'static str] {
    &["Word", "Excel", "PowerPoint", "Access"]
}

pub fn office_application_supported(application: &str) -> bool {
    office_supported_mru_applications()
        .iter()
        .any(|supported| application.eq_ignore_ascii_case(supported))
}

#[derive(Clone, Debug, Eq, PartialEq, serde::Serialize)]
pub struct OfficeMruRegistryKey {
    pub key_path: String,
    pub office_version: String,
    pub application: String,
    pub account_identity: Option<String>,
    pub value_count: usize,
    pub history_value_count: usize,
    pub non_history_value_count: usize,
    pub supported_version: bool,
    pub supported_application: bool,
    pub support_detail: String,
}

#[derive(Clone, Debug, Eq, PartialEq, serde::Serialize)]
pub struct OfficeInstallationInventoryEntry {
    pub registry_view: String,
    pub office_version: String,
    pub release_label: String,
    pub file_mru_layout_supported: bool,
    pub support_detail: String,
    pub install_root_applications: Vec<String>,
    pub click_to_run_package_version: Option<String>,
    pub click_to_run_product_release_ids: Vec<String>,
    pub evidence: Vec<String>,
}

#[derive(Clone, Debug, Default, Eq, PartialEq, serde::Serialize)]
pub struct OfficeInstallationInventoryReport {
    pub installations: Vec<OfficeInstallationInventoryEntry>,
    pub issues: Vec<String>,
}

fn sort_dedupe_strings(values: &mut Vec<String>) {
    values.sort_by_key(|value| value.to_ascii_lowercase());
    values.dedup_by(|left, right| left.eq_ignore_ascii_case(right));
}

fn office_installation_entry(
    registry_view: &RegistryView,
    office_version: &str,
) -> OfficeInstallationInventoryEntry {
    let support = office_version_support(office_version);
    OfficeInstallationInventoryEntry {
        registry_view: format!("{registry_view:?}"),
        office_version: office_version.into(),
        release_label: support.release_label,
        file_mru_layout_supported: support.file_mru_layout_supported,
        support_detail: support.support_detail,
        install_root_applications: Vec::new(),
        click_to_run_package_version: None,
        click_to_run_product_release_ids: Vec::new(),
        evidence: Vec::new(),
    }
}

fn update_office_installation_entry(
    entries: &mut std::collections::BTreeMap<(String, String), OfficeInstallationInventoryEntry>,
    registry_view: &RegistryView,
    office_version: &str,
    update: impl FnOnce(&mut OfficeInstallationInventoryEntry),
) {
    let key = (format!("{registry_view:?}"), office_version.to_string());
    let entry = entries
        .entry(key)
        .or_insert_with(|| office_installation_entry(registry_view, office_version));
    update(entry);
    sort_dedupe_strings(&mut entry.install_root_applications);
    sort_dedupe_strings(&mut entry.click_to_run_product_release_ids);
    sort_dedupe_strings(&mut entry.evidence);
}

pub fn inventory_office_installations() -> OfficeInstallationInventoryReport {
    inventory_office_installations_under(r"HKLM\Software\Microsoft\Office")
}

pub fn inventory_office_installations_under(
    machine_base_path: &str,
) -> OfficeInstallationInventoryReport {
    let mut entries = std::collections::BTreeMap::new();
    let mut issues = Vec::new();
    for registry_view in [RegistryView::X64, RegistryView::X86] {
        match registry_subkey_names_if_present(&registry_view, machine_base_path) {
            Ok(Some(versions)) => {
                for office_version in versions {
                    if !office_version
                        .chars()
                        .next()
                        .is_some_and(|character| character.is_ascii_digit())
                    {
                        continue;
                    }
                    for application in [
                        "Word",
                        "Excel",
                        "PowerPoint",
                        "Access",
                        "Outlook",
                        "OneNote",
                        "Visio",
                        "Project",
                        "Common",
                    ] {
                        let install_root_path = format!(
                            r"{machine_base_path}\{office_version}\{application}\InstallRoot"
                        );
                        match registry_string_value_if_present(
                            &registry_view,
                            &install_root_path,
                            "Path",
                        ) {
                            Ok(Some(_)) => update_office_installation_entry(
                                &mut entries,
                                &registry_view,
                                &office_version,
                                |entry| {
                                    entry.install_root_applications.push(application.into());
                                    entry.evidence.push(format!("install-root:{application}"));
                                },
                            ),
                            Ok(None) => {}
                            Err(error) => issues.push(format!(
                                "{install_root_path} unreadable during Office inventory: {error}"
                            )),
                        }
                    }
                }
            }
            Ok(None) => {}
            Err(error) => issues.push(format!(
                "{machine_base_path} unreadable in {registry_view:?} Office inventory: {error}"
            )),
        }

        let inventory_key = format!(r"{machine_base_path}\ClickToRun\Inventory\Office\16.0");
        let package_version = match registry_string_value_if_present(
            &registry_view,
            &inventory_key,
            "OfficePackageVersion",
        ) {
            Ok(value) => value,
            Err(error) => {
                issues.push(format!(
                    "{inventory_key} OfficePackageVersion unreadable: {error}"
                ));
                None
            }
        };
        let product_release_ids = match registry_string_value_if_present(
            &registry_view,
            &inventory_key,
            "OfficeProductReleaseIds",
        ) {
            Ok(value) => value,
            Err(error) => {
                issues.push(format!(
                    "{inventory_key} OfficeProductReleaseIds unreadable: {error}"
                ));
                None
            }
        };
        if package_version.is_some() || product_release_ids.is_some() {
            let package_version = package_version.clone();
            let product_release_ids = product_release_ids
                .map(|value| {
                    value
                        .split([',', ';'])
                        .map(str::trim)
                        .filter(|part| !part.is_empty())
                        .map(str::to_string)
                        .collect::<Vec<_>>()
                })
                .unwrap_or_default();
            update_office_installation_entry(&mut entries, &registry_view, "16.0", |entry| {
                entry.click_to_run_package_version = package_version;
                entry.click_to_run_product_release_ids = product_release_ids;
                entry.evidence.push("click-to-run-inventory".into());
            });
        }
    }
    let installations = entries.into_values().collect();
    issues.sort();
    issues.dedup();
    OfficeInstallationInventoryReport {
        installations,
        issues,
    }
}

pub fn office_processes_running() -> Vec<RunningProcess> {
    const OFFICE_EXECUTABLES: &[&str] = &[
        "winword.exe",
        "excel.exe",
        "powerpnt.exe",
        "outlook.exe",
        "onenote.exe",
        "msaccess.exe",
        "visio.exe",
        "winproj.exe",
    ];
    try_enumerate_running_processes_matching(|name| {
        OFFICE_EXECUTABLES
            .iter()
            .any(|candidate| name.eq_ignore_ascii_case(candidate))
    })
    .unwrap_or_default()
}

fn office_file_mru_value_is_history(value_name: &str) -> bool {
    let normalized = value_name.trim().to_ascii_lowercase();
    let Some(remainder) = normalized.strip_prefix("item") else {
        return false;
    };
    let digits = remainder.trim_start();
    !digits.is_empty() && digits.chars().all(|character| character.is_ascii_digit())
}

pub fn office_mru_value_names(key_path: &str) -> Result<Vec<String>, String> {
    Ok(registry_value_names_if_present(&RegistryView::X64, key_path)?.unwrap_or_default())
}

pub fn office_mru_history_value_names(key_path: &str) -> Result<Vec<String>, String> {
    let mut names = office_mru_value_names(key_path)?
        .into_iter()
        .filter(|name| office_file_mru_value_is_history(name))
        .collect::<Vec<_>>();
    names.sort_by_key(|name| name.to_ascii_lowercase());
    Ok(names)
}

fn append_office_file_mru_key(
    results: &mut Vec<OfficeMruRegistryKey>,
    file_mru_path: String,
    office_version: &str,
    application: &str,
    account_identity: Option<String>,
) -> Result<(), String> {
    let Some(value_names) = registry_value_names_if_present(&RegistryView::X64, &file_mru_path)?
    else {
        return Ok(());
    };
    let history_value_count = value_names
        .iter()
        .filter(|name| office_file_mru_value_is_history(name))
        .count();
    let support = office_version_support(office_version);
    results.push(OfficeMruRegistryKey {
        key_path: file_mru_path,
        office_version: office_version.into(),
        application: application.into(),
        account_identity,
        value_count: value_names.len(),
        history_value_count,
        non_history_value_count: value_names.len().saturating_sub(history_value_count),
        supported_version: support.file_mru_layout_supported,
        supported_application: office_application_supported(application),
        support_detail: support.support_detail,
    });
    Ok(())
}

pub fn discover_office_mru_registry_keys() -> Result<Vec<OfficeMruRegistryKey>, String> {
    discover_office_mru_registry_keys_under(r"HKCU\Software\Microsoft\Office")
}

pub fn discover_office_mru_registry_keys_under(
    base_path: &str,
) -> Result<Vec<OfficeMruRegistryKey>, String> {
    let versions =
        registry_subkey_names_if_present(&RegistryView::X64, base_path)?.unwrap_or_default();
    let mut results = Vec::new();
    for version in versions {
        let version_path = format!(r"{base_path}\{version}");
        let Some(applications) =
            registry_subkey_names_if_present(&RegistryView::X64, &version_path)?
        else {
            continue;
        };
        for application in applications {
            append_office_file_mru_key(
                &mut results,
                format!(r"{version_path}\{application}\File MRU"),
                &version,
                &application,
                None,
            )?;
            for user_mru_leaf in ["User MRU", "UserMRU"] {
                let user_mru_path = format!(r"{version_path}\{application}\{user_mru_leaf}");
                let Some(accounts) =
                    registry_subkey_names_if_present(&RegistryView::X64, &user_mru_path)?
                else {
                    continue;
                };
                for account in accounts {
                    append_office_file_mru_key(
                        &mut results,
                        format!(r"{user_mru_path}\{account}\File MRU"),
                        &version,
                        &application,
                        Some(account),
                    )?;
                }
            }
        }
    }
    results.sort_by_key(|key| key.key_path.to_lowercase());
    results.dedup_by(|left, right| left.key_path.eq_ignore_ascii_case(&right.key_path));
    Ok(results)
}

pub struct WindowsSecurityMetadataIo;

impl wcleaner_backup::SecurityMetadataIo for WindowsSecurityMetadataIo {
    fn capture_security_descriptor(&self, path: &std::path::Path) -> Result<String, String> {
        use windows::Win32::Foundation::{HLOCAL, LocalFree};
        use windows::Win32::Security::Authorization::{
            ConvertSecurityDescriptorToStringSecurityDescriptorW, GetNamedSecurityInfoW,
            SE_FILE_OBJECT,
        };
        use windows::Win32::Security::{
            DACL_SECURITY_INFORMATION, GROUP_SECURITY_INFORMATION, OWNER_SECURITY_INFORMATION,
            PSECURITY_DESCRIPTOR,
        };
        use windows::core::{PCWSTR, PWSTR};

        let security_information =
            OWNER_SECURITY_INFORMATION | GROUP_SECURITY_INFORMATION | DACL_SECURITY_INFORMATION;
        let path_wide = wcleaner_backup::win32_path_wide(path);
        let mut descriptor = PSECURITY_DESCRIPTOR(std::ptr::null_mut());
        // SAFETY: `path_wide` is null-terminated UTF-16 and outlives the call.
        // `descriptor` is a valid output pointer. On success the descriptor is
        // a LocalAlloc allocation released below.
        let result = unsafe {
            GetNamedSecurityInfoW(
                PCWSTR(path_wide.as_ptr()),
                SE_FILE_OBJECT,
                security_information,
                None,
                None,
                None,
                None,
                &mut descriptor,
            )
        };
        if result.0 != 0 {
            return Err(std::io::Error::from_raw_os_error(result.0 as i32).to_string());
        }
        let mut sddl = PWSTR(std::ptr::null_mut());
        // SAFETY: `descriptor` is valid until it is freed. `sddl` is a valid
        // output pointer for another LocalAlloc allocation.
        let conversion = unsafe {
            ConvertSecurityDescriptorToStringSecurityDescriptorW(
                descriptor,
                1,
                security_information,
                &mut sddl,
                None,
            )
        };
        if let Err(error) = conversion {
            unsafe {
                let _ = LocalFree(Some(HLOCAL(descriptor.0)));
            }
            return Err(error.to_string());
        }
        // SAFETY: `sddl` points to a null-terminated UTF-16 string allocated by
        // the conversion API. It is copied into an owned Rust string before the
        // allocation is released.
        let value = unsafe { sddl.to_string() }.map_err(|error| error.to_string())?;
        unsafe {
            let _ = LocalFree(Some(HLOCAL(sddl.0.cast())));
            let _ = LocalFree(Some(HLOCAL(descriptor.0)));
        }
        Ok(value)
    }

    fn apply_security_descriptor(&self, path: &std::path::Path, sddl: &str) -> Result<(), String> {
        use windows::Win32::Foundation::{HLOCAL, LocalFree};
        use windows::Win32::Security::Authorization::{
            ConvertStringSecurityDescriptorToSecurityDescriptorW, SE_FILE_OBJECT,
            SetNamedSecurityInfoW,
        };
        use windows::Win32::Security::{
            ACL, DACL_SECURITY_INFORMATION, GROUP_SECURITY_INFORMATION, GetSecurityDescriptorDacl,
            GetSecurityDescriptorGroup, GetSecurityDescriptorOwner, OWNER_SECURITY_INFORMATION,
            PSECURITY_DESCRIPTOR, PSID,
        };
        use windows::core::BOOL;
        use windows::core::PCWSTR;

        let sddl_wide = registry_wide(sddl);
        let mut descriptor = PSECURITY_DESCRIPTOR(std::ptr::null_mut());
        // SAFETY: `sddl_wide` is null-terminated UTF-16 and outlives the call.
        // `descriptor` is a valid output pointer whose LocalAlloc allocation is
        // released after the component pointers it owns are no longer needed.
        unsafe {
            ConvertStringSecurityDescriptorToSecurityDescriptorW(
                PCWSTR(sddl_wide.as_ptr()),
                1,
                &mut descriptor,
                None,
            )
        }
        .map_err(|error| error.to_string())?;

        let mut owner = PSID(std::ptr::null_mut());
        let mut owner_defaulted = BOOL(0);
        let mut group = PSID(std::ptr::null_mut());
        let mut group_defaulted = BOOL(0);
        let mut dacl_present = BOOL(0);
        let mut dacl: *mut ACL = std::ptr::null_mut();
        let mut dacl_defaulted = BOOL(0);
        // SAFETY: `descriptor` is valid and each output pointer references a
        // distinct valid variable. Returned owner/group/DACL pointers borrow
        // memory owned by `descriptor`, which remains alive until after
        // SetNamedSecurityInfoW returns.
        let component_result = unsafe {
            GetSecurityDescriptorOwner(descriptor, &mut owner, &mut owner_defaulted)
                .and_then(|_| {
                    GetSecurityDescriptorGroup(descriptor, &mut group, &mut group_defaulted)
                })
                .and_then(|_| {
                    GetSecurityDescriptorDacl(
                        descriptor,
                        &mut dacl_present,
                        &mut dacl,
                        &mut dacl_defaulted,
                    )
                })
        };
        if let Err(error) = component_result {
            unsafe {
                let _ = LocalFree(Some(HLOCAL(descriptor.0)));
            }
            return Err(error.to_string());
        }

        let path_wide = wcleaner_backup::win32_path_wide(path);
        // SAFETY: `path_wide` is null-terminated UTF-16 and owner/group/DACL
        // pointers borrow the still-live converted security descriptor. A null
        // DACL with dacl_present false is passed as None; otherwise the valid
        // ACL pointer is passed.
        let result = unsafe {
            SetNamedSecurityInfoW(
                PCWSTR(path_wide.as_ptr()),
                SE_FILE_OBJECT,
                OWNER_SECURITY_INFORMATION | GROUP_SECURITY_INFORMATION | DACL_SECURITY_INFORMATION,
                Some(owner),
                Some(group),
                if dacl_present.0 != 0 {
                    Some(dacl.cast_const())
                } else {
                    None
                },
                None,
            )
        };
        unsafe {
            let _ = LocalFree(Some(HLOCAL(descriptor.0)));
        }
        if result.0 != 0 {
            return Err(std::io::Error::from_raw_os_error(result.0 as i32).to_string());
        }
        Ok(())
    }
}

#[derive(Debug, thiserror::Error)]
pub enum VaultSecurityError {
    #[error("failed to create backup vault: {0}")]
    Create(String),
    #[error("failed to initialize backup vault security: {0}")]
    Security(String),
}

/// Prepares a backup folder that only SYSTEM and administrators can open.
///
/// Any user can create folders in `C:\ProgramData`, so somebody could prepare a
/// vault with backups of their own making before the first real one. Such a
/// folder is moved aside, never used and never deleted.
pub fn ensure_protected_backup_vault(vault: &std::path::Path) -> Result<(), VaultSecurityError> {
    if ensure_protected_directory(vault)? || directory_is_empty(vault)? {
        return Ok(());
    }
    let mut name = vault
        .file_name()
        .ok_or_else(|| VaultSecurityError::Security("backup vault has no folder name".into()))?
        .to_os_string();
    let unique = random_bytes(8).map_err(VaultSecurityError::Security)?;
    name.push(format!(".untrusted-{}", wcleaner_core::hex_lower(&unique)));
    std::fs::rename(vault, vault.with_file_name(name)).map_err(|error| {
        VaultSecurityError::Security(format!(
            "backup vault was prepared by another account and could not be moved aside: {error}"
        ))
    })?;
    std::fs::create_dir(vault).map_err(|error| VaultSecurityError::Create(error.to_string()))?;
    if ensure_protected_directory(vault)? || directory_is_empty(vault)? {
        return Ok(());
    }
    Err(VaultSecurityError::Security(
        "backup vault was prepared by another account".into(),
    ))
}

fn directory_is_empty(path: &std::path::Path) -> Result<bool, VaultSecurityError> {
    std::fs::read_dir(path)
        .map(|mut entries| entries.next().is_none())
        .map_err(|error| VaultSecurityError::Security(error.to_string()))
}

/// Creates the folder if needed and lets only SYSTEM and administrators open
/// it. Returns whether one of them already owned it. If not, whatever is inside
/// may come from somebody else.
pub fn ensure_protected_directory(vault: &std::path::Path) -> Result<bool, VaultSecurityError> {
    // A protected directory reached through reparse indirection is not
    // protected at all: the ACL lands on the reparse target (or worse, the
    // creator swaps the link afterwards). This applies equally to junctions in
    // ancestor components, not just the final vault name.
    if vault.ancestors().any(path_is_reparse_point) {
        return Err(VaultSecurityError::Security(
            "protected directory path or ancestor must not be a reparse point".into(),
        ));
    }
    std::fs::create_dir_all(vault)
        .map_err(|error| VaultSecurityError::Create(error.to_string()))?;
    restrict_directory_to_system_and_administrators(vault)
}

/// True when the path itself carries FILE_ATTRIBUTE_REPARSE_POINT (junction,
/// symlink, or other reparse tag). Missing paths report false; callers decide
/// whether absence is acceptable.
pub fn path_is_reparse_point(path: &std::path::Path) -> bool {
    use windows::Win32::Storage::FileSystem::{FILE_ATTRIBUTE_REPARSE_POINT, GetFileAttributesW};

    let wide = registry_wide(&path.to_string_lossy());
    // SAFETY: `wide` is null-terminated UTF-16 and outlives the call.
    let attributes = unsafe { GetFileAttributesW(PCWSTR(wide.as_ptr())) };
    attributes != u32::MAX && (attributes & FILE_ATTRIBUTE_REPARSE_POINT.0) != 0
}

/// Cryptographically secure random bytes from the operating system
/// (BCryptGenRandom with the system-preferred RNG).
pub fn random_bytes(length: usize) -> Result<Vec<u8>, String> {
    use windows_sys::Win32::Security::Cryptography::BCryptGenRandom;

    const BCRYPT_USE_SYSTEM_PREFERRED_RNG: u32 = 0x0000_0002;
    let mut buffer = vec![0u8; length];
    // SAFETY: `buffer` is valid writable memory of exactly `length` bytes for
    // the duration of the call; the null algorithm handle selects the
    // system-preferred RNG in combination with the flag.
    let status = unsafe {
        BCryptGenRandom(
            std::ptr::null_mut(),
            buffer.as_mut_ptr(),
            length as u32,
            BCRYPT_USE_SYSTEM_PREFERRED_RNG,
        )
    };
    if status != 0 {
        return Err(format!(
            "system random generation failed: NTSTATUS {status:#x}"
        ));
    }
    Ok(buffer)
}

struct DirectoryHandleGuard(windows::Win32::Foundation::HANDLE);

impl Drop for DirectoryHandleGuard {
    fn drop(&mut self) {
        // SAFETY: the guard owns a live CreateFileW handle exactly once.
        unsafe {
            let _ = windows::Win32::Foundation::CloseHandle(self.0);
        }
    }
}

fn open_directory_security_handle(
    path: &std::path::Path,
) -> Result<
    (
        DirectoryHandleGuard,
        windows::Win32::Storage::FileSystem::BY_HANDLE_FILE_INFORMATION,
    ),
    VaultSecurityError,
> {
    use windows::Win32::Storage::FileSystem::{
        BY_HANDLE_FILE_INFORMATION, CreateFileW, FILE_ATTRIBUTE_DIRECTORY,
        FILE_ATTRIBUTE_REPARSE_POINT, FILE_FLAG_BACKUP_SEMANTICS, FILE_FLAG_OPEN_REPARSE_POINT,
        FILE_SHARE_DELETE, FILE_SHARE_READ, FILE_SHARE_WRITE, GetFileInformationByHandle,
        OPEN_EXISTING, READ_CONTROL, WRITE_DAC, WRITE_OWNER,
    };
    use windows::core::PCWSTR;

    let wide = registry_wide(&path.to_string_lossy());
    // SAFETY: `wide` is null-terminated UTF-16 and outlives the call. Opening
    // with OPEN_REPARSE_POINT is deliberate: a junction must expose itself as
    // the object being secured rather than silently redirecting the ACL to a
    // different target.
    let handle = unsafe {
        CreateFileW(
            PCWSTR(wide.as_ptr()),
            READ_CONTROL.0 | WRITE_DAC.0 | WRITE_OWNER.0,
            FILE_SHARE_READ | FILE_SHARE_WRITE | FILE_SHARE_DELETE,
            None,
            OPEN_EXISTING,
            FILE_FLAG_BACKUP_SEMANTICS | FILE_FLAG_OPEN_REPARSE_POINT,
            None,
        )
    }
    .map_err(|error| {
        VaultSecurityError::Security(format!("protected directory open failed: {error}"))
    })?;
    let guard = DirectoryHandleGuard(handle);
    let mut info = BY_HANDLE_FILE_INFORMATION::default();
    // SAFETY: `guard.0` is a live file handle and `info` is valid writable
    // memory for the duration of the call.
    unsafe { GetFileInformationByHandle(guard.0, &mut info) }.map_err(|error| {
        VaultSecurityError::Security(format!(
            "protected directory identity query failed: {error}"
        ))
    })?;
    if info.dwFileAttributes & FILE_ATTRIBUTE_REPARSE_POINT.0 != 0 {
        return Err(VaultSecurityError::Security(
            "protected directory must not be a reparse point".into(),
        ));
    }
    if info.dwFileAttributes & FILE_ATTRIBUTE_DIRECTORY.0 == 0 {
        return Err(VaultSecurityError::Security(
            "protected vault path is not a directory".into(),
        ));
    }
    Ok((guard, info))
}

fn same_file_identity(
    left: &windows::Win32::Storage::FileSystem::BY_HANDLE_FILE_INFORMATION,
    right: &windows::Win32::Storage::FileSystem::BY_HANDLE_FILE_INFORMATION,
) -> bool {
    left.dwVolumeSerialNumber == right.dwVolumeSerialNumber
        && left.nFileIndexHigh == right.nFileIndexHigh
        && left.nFileIndexLow == right.nFileIndexLow
}

fn directory_owner_is_trusted(
    directory: &DirectoryHandleGuard,
) -> Result<bool, VaultSecurityError> {
    use windows::Win32::Foundation::{HLOCAL, LocalFree};
    use windows::Win32::Security::Authorization::{GetSecurityInfo, SE_FILE_OBJECT};
    use windows::Win32::Security::{
        IsWellKnownSid, OWNER_SECURITY_INFORMATION, PSECURITY_DESCRIPTOR, PSID,
        WinBuiltinAdministratorsSid, WinLocalSystemSid,
    };

    let mut owner = PSID::default();
    let mut descriptor = PSECURITY_DESCRIPTOR::default();
    // SAFETY: the handle is live and was opened with READ_CONTROL. Both output
    // pointers are valid. `owner` points into `descriptor`, freed below.
    let result = unsafe {
        GetSecurityInfo(
            directory.0,
            SE_FILE_OBJECT,
            OWNER_SECURITY_INFORMATION,
            Some(&mut owner),
            None,
            None,
            None,
            Some(&mut descriptor),
        )
    };
    if result.0 != 0 {
        return Err(VaultSecurityError::Security(
            std::io::Error::from_raw_os_error(result.0 as i32).to_string(),
        ));
    }
    // SAFETY: `owner` stays valid until `descriptor` is freed, exactly once.
    unsafe {
        let trusted = !owner.0.is_null()
            && (IsWellKnownSid(owner, WinBuiltinAdministratorsSid).as_bool()
                || IsWellKnownSid(owner, WinLocalSystemSid).as_bool());
        let _ = LocalFree(Some(HLOCAL(descriptor.0)));
        Ok(trusted)
    }
}

fn restrict_directory_to_system_and_administrators(
    path: &std::path::Path,
) -> Result<bool, VaultSecurityError> {
    use windows::Win32::Foundation::{GENERIC_ALL, HLOCAL, LocalFree};
    use windows::Win32::Security::Authorization::{
        ConvertStringSidToSidW, GRANT_ACCESS, NO_MULTIPLE_TRUSTEE, SE_FILE_OBJECT,
        SetEntriesInAclW, SetSecurityInfo, TRUSTEE_IS_SID, TRUSTEE_IS_USER,
        TRUSTEE_IS_WELL_KNOWN_GROUP, TRUSTEE_W,
    };
    use windows::Win32::Security::{
        ACL, DACL_SECURITY_INFORMATION, PROTECTED_DACL_SECURITY_INFORMATION,
        SUB_CONTAINERS_AND_OBJECTS_INHERIT,
    };
    use windows::core::{PWSTR, w};

    // Opening a user-owned preplanted directory for WRITE_OWNER can require
    // the take-ownership privilege before any DACL/owner mutation is possible.
    // Enable it before opening; systems where it is unavailable still fail
    // closed at the open or SetSecurityInfo boundary rather than half-applying.
    let _ = enable_process_privilege(windows::Win32::Security::SE_TAKE_OWNERSHIP_NAME);
    let (directory, identity) = open_directory_security_handle(path)?;
    let trusted = directory_owner_is_trusted(&directory)?;
    let mut system_sid = windows::Win32::Security::PSID(std::ptr::null_mut());
    let mut administrators_sid = windows::Win32::Security::PSID(std::ptr::null_mut());
    // SAFETY: both output pointers reference distinct valid PSID values. The
    // returned SID allocations are released with LocalFree before every return
    // after conversion succeeds.
    unsafe {
        ConvertStringSidToSidW(w!("S-1-5-18"), &mut system_sid)
            .map_err(|error| VaultSecurityError::Security(error.to_string()))?;
        ConvertStringSidToSidW(w!("S-1-5-32-544"), &mut administrators_sid).map_err(|error| {
            let _ = LocalFree(Some(HLOCAL(system_sid.0)));
            VaultSecurityError::Security(error.to_string())
        })?;
    }

    let trustee = |sid: windows::Win32::Security::PSID, trustee_type| TRUSTEE_W {
        pMultipleTrustee: std::ptr::null_mut(),
        MultipleTrusteeOperation: NO_MULTIPLE_TRUSTEE,
        TrusteeForm: TRUSTEE_IS_SID,
        TrusteeType: trustee_type,
        ptstrName: PWSTR(sid.0.cast()),
    };
    let entries = [
        windows::Win32::Security::Authorization::EXPLICIT_ACCESS_W {
            grfAccessPermissions: GENERIC_ALL.0,
            grfAccessMode: GRANT_ACCESS,
            grfInheritance: SUB_CONTAINERS_AND_OBJECTS_INHERIT,
            Trustee: trustee(system_sid, TRUSTEE_IS_USER),
        },
        windows::Win32::Security::Authorization::EXPLICIT_ACCESS_W {
            grfAccessPermissions: GENERIC_ALL.0,
            grfAccessMode: GRANT_ACCESS,
            grfInheritance: SUB_CONTAINERS_AND_OBJECTS_INHERIT,
            Trustee: trustee(administrators_sid, TRUSTEE_IS_WELL_KNOWN_GROUP),
        },
    ];
    let mut acl: *mut ACL = std::ptr::null_mut();
    // SAFETY: `entries` outlives the call and each trustee references a valid
    // SID allocation. `acl` is a valid output pointer and the returned ACL is
    // freed with LocalFree after SetSecurityInfo no longer needs it.
    let result = unsafe { SetEntriesInAclW(Some(&entries), None, &mut acl) };
    if result.0 != 0 {
        unsafe {
            let _ = LocalFree(Some(HLOCAL(system_sid.0)));
            let _ = LocalFree(Some(HLOCAL(administrators_sid.0)));
        }
        return Err(VaultSecurityError::Security(
            std::io::Error::from_raw_os_error(result.0 as i32).to_string(),
        ));
    }

    // Ownership is part of the protection, not an afterthought: the owner of
    // a directory can rewrite its DACL at any time regardless of the ACL
    // contents, so a preexisting user-owned directory would still be
    // attacker-controlled after hardening. Ownership is reset to the
    // Administrators group along with the DACL. SE_RESTORE best-effort enables
    // the assignment; without it the API fails honestly rather than
    // half-applying protection.
    let _ = enable_process_privilege(windows::Win32::Security::SE_RESTORE_NAME);
    // SAFETY: `directory.0` is a live handle pinning the exact directory object
    // opened above. `acl` is a valid ACL allocated by SetEntriesInAclW and both
    // SIDs remain valid until the LocalFree calls below. Applying security to
    // the handle rather than the path prevents a pre-open namespace replacement
    // from redirecting protection to a different object.
    let result = unsafe {
        SetSecurityInfo(
            directory.0,
            SE_FILE_OBJECT,
            DACL_SECURITY_INFORMATION
                | PROTECTED_DACL_SECURITY_INFORMATION
                | windows::Win32::Security::OWNER_SECURITY_INFORMATION,
            Some(administrators_sid),
            None,
            Some(acl),
            None,
        )
    };
    unsafe {
        let _ = LocalFree(Some(HLOCAL(acl.cast())));
        let _ = LocalFree(Some(HLOCAL(system_sid.0)));
        let _ = LocalFree(Some(HLOCAL(administrators_sid.0)));
    }
    if result.0 != 0 {
        return Err(VaultSecurityError::Security(
            std::io::Error::from_raw_os_error(result.0 as i32).to_string(),
        ));
    }

    // Namespace replacement before the handle was secured must not turn the
    // hardened object into a decoy while later path-based key/journal writes
    // land in attacker-controlled replacement storage. Once the ACL above is
    // applied an unprivileged attacker can no longer replace the protected
    // directory, so proving that reopening the same path yields the same file
    // identity closes the swap race rather than merely narrowing it.
    let (_verification_handle, verification_identity) = open_directory_security_handle(path)?;
    if !same_file_identity(&identity, &verification_identity) {
        return Err(VaultSecurityError::Security(
            "protected directory identity changed during security application".into(),
        ));
    }
    Ok(trusted)
}

pub fn validate_shortcut_creation_input(
    link_path: &str,
    target_path: &str,
    arguments: &str,
) -> Result<(), String> {
    if link_path.is_empty() || link_path.len() > 1024 || link_path.chars().any(|c| c.is_control()) {
        return Err("shortcut link path is empty, too long, or contains control characters".into());
    }
    if !link_path.to_ascii_lowercase().ends_with(".lnk") {
        return Err("shortcut link path must end in .lnk".into());
    }
    let link = std::path::Path::new(link_path);
    if !link.is_absolute() {
        return Err("shortcut link path must be absolute".into());
    }
    if link.exists() {
        return Err("shortcut link already exists; refusing to overwrite".into());
    }
    let Some(parent) = link.parent() else {
        return Err("shortcut link path has no parent directory".into());
    };
    if !parent.is_dir() {
        return Err("shortcut parent directory does not exist".into());
    }
    if target_path.is_empty()
        || target_path.len() > 1024
        || target_path.chars().any(|c| c.is_control())
    {
        return Err(
            "shortcut target path is empty, too long, or contains control characters".into(),
        );
    }
    let target = std::path::Path::new(target_path);
    if !target.is_absolute() {
        return Err("shortcut target path must be absolute".into());
    }
    if !target.is_file() {
        return Err("shortcut target does not exist or is not a file".into());
    }
    if arguments.len() > 1024 || arguments.chars().any(|c| c.is_control()) {
        return Err("shortcut arguments are too long or contain control characters".into());
    }
    Ok(())
}

#[cfg(windows)]
pub fn create_shortcut_link(
    link_path: &str,
    target_path: &str,
    arguments: &str,
) -> Result<(), String> {
    use windows::Win32::System::Com::{
        CLSCTX_INPROC_SERVER, COINIT_APARTMENTTHREADED, CoCreateInstance, CoInitializeEx,
        CoUninitialize, IPersistFile,
    };
    use windows::Win32::UI::Shell::{IShellLinkW, ShellLink};
    use windows::core::HSTRING;
    use windows::core::Interface;

    validate_shortcut_creation_input(link_path, target_path, arguments)?;
    unsafe {
        CoInitializeEx(None, COINIT_APARTMENTTHREADED)
            .ok()
            .map_err(|error| format!("failed to initialize COM for shortcut creation: {error}"))?;
        let result = (|| {
            let shell_link: IShellLinkW = CoCreateInstance(&ShellLink, None, CLSCTX_INPROC_SERVER)
                .map_err(|error| format!("failed to create ShellLink object: {error}"))?;
            shell_link
                .SetPath(&HSTRING::from(target_path))
                .map_err(|error| format!("failed to set shortcut target: {error}"))?;
            if !arguments.is_empty() {
                shell_link
                    .SetArguments(&HSTRING::from(arguments))
                    .map_err(|error| format!("failed to set shortcut arguments: {error}"))?;
            }
            if let Some(parent) = std::path::Path::new(target_path).parent() {
                let _ = shell_link.SetWorkingDirectory(&HSTRING::from(parent.as_os_str()));
            }
            let persist: IPersistFile = shell_link
                .cast()
                .map_err(|error| format!("failed to access shortcut persistence: {error}"))?;
            persist
                .Save(&HSTRING::from(link_path), true)
                .map_err(|error| format!("failed to save shortcut: {error}"))?;
            Ok::<(), String>(())
        })();
        CoUninitialize();
        result
    }?;
    if !std::path::Path::new(link_path).is_file() {
        return Err("shortcut creation did not produce the expected .lnk file".into());
    }
    Ok(())
}

#[cfg(not(windows))]
pub fn create_shortcut_link(
    _link_path: &str,
    _target_path: &str,
    _arguments: &str,
) -> Result<(), String> {
    Err("shortcut creation is only supported on Windows".into())
}

/// What a resolved shortcut points at: the target path (as written in the
/// link, not canonicalized), its arguments, and its working directory. A
/// picker must never resolve by shortcut NAME — identity comes only from the
/// resolved target path matched against inventory install locations.
#[derive(Debug, Clone, Eq, PartialEq, serde::Serialize)]
pub struct ResolvedShortcut {
    pub target_path: String,
    pub arguments: String,
    pub working_directory: String,
}

#[cfg(windows)]
pub fn resolve_shortcut_link(link_path: &str) -> Result<ResolvedShortcut, String> {
    use windows::Win32::System::Com::{
        CLSCTX_INPROC_SERVER, COINIT_APARTMENTTHREADED, CoCreateInstance, CoInitializeEx,
        CoUninitialize, IPersistFile,
    };
    use windows::Win32::UI::Shell::{IShellLinkW, ShellLink};
    use windows::core::{HSTRING, Interface, PWSTR};

    if !std::path::Path::new(link_path).is_file() {
        return Err("shortcut file does not exist".into());
    }
    unsafe {
        CoInitializeEx(None, COINIT_APARTMENTTHREADED)
            .ok()
            .map_err(|error| {
                format!("failed to initialize COM for shortcut resolution: {error}")
            })?;
        let result = (|| {
            let shell_link: IShellLinkW = CoCreateInstance(&ShellLink, None, CLSCTX_INPROC_SERVER)
                .map_err(|error| format!("failed to create ShellLink object: {error}"))?;
            let persist: IPersistFile = shell_link
                .cast()
                .map_err(|error| format!("failed to access shortcut persistence: {error}"))?;
            persist
                .Load(
                    &HSTRING::from(link_path),
                    windows::Win32::System::Com::STGM_READ,
                )
                .map_err(|error| {
                    format!("failed to load shortcut (corrupt or not a link): {error}")
                })?;
            let mut target_buf = [0u16; 1024];
            let mut find_data = std::mem::zeroed();
            shell_link
                .GetPath(
                    &mut target_buf,
                    &mut find_data,
                    windows::Win32::UI::Shell::SLGP_RAWPATH.0 as u32,
                )
                .map_err(|error| format!("shortcut has no filesystem target: {error}"))?;
            let target_len = target_buf
                .iter()
                .position(|c| *c == 0)
                .unwrap_or(target_buf.len());
            let target_path = String::from_utf16_lossy(&target_buf[..target_len]);
            if target_path.is_empty() {
                return Err("shortcut target is empty (virtual or shell-item link)".into());
            }
            let mut args_buf = [0u16; 2048];
            shell_link
                .GetArguments(&mut args_buf)
                .map_err(|error| format!("failed to read shortcut arguments: {error}"))?;
            let args_len = args_buf
                .iter()
                .position(|c| *c == 0)
                .unwrap_or(args_buf.len());
            let arguments = String::from_utf16_lossy(&args_buf[..args_len]);
            let mut wd_buf = [0u16; 1024];
            shell_link
                .GetWorkingDirectory(&mut wd_buf)
                .map_err(|error| format!("failed to read shortcut working directory: {error}"))?;
            let wd_len = wd_buf.iter().position(|c| *c == 0).unwrap_or(wd_buf.len());
            let working_directory = String::from_utf16_lossy(&wd_buf[..wd_len]);
            let _ = PWSTR::null();
            Ok::<ResolvedShortcut, String>(ResolvedShortcut {
                target_path,
                arguments,
                working_directory,
            })
        })();
        CoUninitialize();
        result
    }
}

#[cfg(not(windows))]
pub fn resolve_shortcut_link(_link_path: &str) -> Result<ResolvedShortcut, String> {
    Err("shortcut resolution is only supported on Windows".into())
}

pub fn user_startup_folder() -> Option<std::path::PathBuf> {
    std::env::var_os("APPDATA").map(|appdata| {
        std::path::PathBuf::from(appdata)
            .join("Microsoft")
            .join("Windows")
            .join("Start Menu")
            .join("Programs")
            .join("Startup")
    })
}

pub fn valid_startup_link_name(name: &str) -> Result<(), String> {
    if name.is_empty() || name.len() > 128 {
        return Err("startup item name is empty or too long".into());
    }
    if name.chars().any(|c| {
        c.is_control() || matches!(c, '/' | '\\' | ':' | '*' | '?' | '"' | '<' | '>' | '|')
    }) {
        return Err("startup item name contains characters that are invalid in file names".into());
    }
    if name.trim() != name || name.ends_with('.') || name.ends_with(' ') {
        return Err("startup item name has leading/trailing whitespace or a trailing dot".into());
    }
    Ok(())
}

#[cfg(test)]
mod registry_encoding_tests {
    use super::*;
    use wcleaner_backup::SecurityMetadataIo;

    #[test]
    fn string_encoding_has_one_terminator_and_multi_string_has_two() {
        let string = registry_string_bytes("A");
        assert_eq!(string, vec![65, 0, 0, 0]);
        let multi = registry_wide_bytes(&["A".into(), "B".into()]);
        assert_eq!(multi, vec![65, 0, 0, 0, 66, 0, 0, 0, 0, 0]);
    }

    #[test]
    fn registry_scan_value_decoding_matches_registry_crate_text_rules() {
        let utf16 = "Fixture ✓"
            .encode_utf16()
            .chain(std::iter::once(0))
            .flat_map(u16::to_le_bytes)
            .collect::<Vec<_>>();
        assert_eq!(
            decode_registry_value_text(windows_sys::Win32::System::Registry::REG_SZ, &utf16),
            "Fixture ✓"
        );
        assert_eq!(
            decode_registry_value_text(windows_sys::Win32::System::Registry::REG_EXPAND_SZ, &utf16),
            "Fixture ✓"
        );
        assert_eq!(
            decode_registry_value_text(
                windows_sys::Win32::System::Registry::REG_DWORD,
                &[0x34, 0x12, 0x00, 0x00]
            ),
            "34120000"
        );
        assert_eq!(
            decode_registry_value_text(windows_sys::Win32::System::Registry::REG_SZ, &[0xff]),
            "ff"
        );
    }

    #[test]
    fn restore_point_descriptions_preserve_unicode_and_enforce_bounds() {
        let description = restore_point_description("WCleaner uninstall ✓").unwrap();
        assert_eq!(description[0], 'W' as u16);
        assert!(description.contains(&0));
        assert!(restore_point_description(&"x".repeat(256)).is_err());
    }

    #[test]
    fn bundled_worker_path_uses_fixed_sibling_executable_name() {
        let path = bundled_elevated_worker_path().unwrap();
        assert_eq!(path.file_name().unwrap(), "wcleaner-elevated-worker.exe");
    }

    #[test]
    fn store_app_json_parse_classifies_system_apps() {
        let json = br#"[{"Name":"System","PackageFullName":"system_1","Version":"1","Publisher":"MS","InstallLocation":"C:/Windows/SystemApps/system","IsFramework":false,"IsResourcePackage":false,"SignatureKind":4,"NonRemovable":true,"Dependencies":["dependency_1","dependency_2"]}]"#;
        let entries = parse_store_apps_json(json).unwrap();
        assert_eq!(entries.len(), 1);
        assert!(entries[0].system_app);
        assert!(entries[0].non_removable);
        assert_eq!(
            entries[0].dependencies,
            vec!["dependency_1".to_string(), "dependency_2".to_string()]
        );
    }

    #[test]
    fn store_app_identity_tracks_exact_inventory_metadata() {
        let entry = StoreAppEntry {
            name: "Fixture".into(),
            display_name: String::new(),
            package_full_name: "Fixture_1.0.0.0_x64__abc".into(),
            version: "1.0.0.0".into(),
            publisher: "CN=Fixture".into(),
            install_location: Some(r"C:\Program Files\WindowsApps\Fixture".into()),
            framework: false,
            resource_package: false,
            non_removable: false,
            system_app: false,
            signature_kind: 3,
            dependencies: vec![],
            package_family_name: "FixtureFamily_abc".into(),
            architecture: "x64".into(),
            publisher_id: "abc".into(),
            resource_id: String::new(),
            bundle: false,
            optional: false,
            development_mode: false,
            status_ok: Some(true),
            status_details: Vec::new(),
            non_removable_known: true,
        };
        let mut changed = entry.clone();
        changed.display_name = "Translated name".into();
        assert_eq!(
            store_app_identity_sha256(&entry),
            store_app_identity_sha256(&changed),
            "the display name follows the language and is not identity"
        );
        changed.version = "1.0.0.1".into();
        assert_ne!(
            store_app_identity_sha256(&entry),
            store_app_identity_sha256(&changed)
        );
        assert!(validate_store_app_removable(&entry).is_ok());
    }

    #[test]
    fn protected_store_app_shapes_are_rejected_before_removal() {
        let base = StoreAppEntry {
            name: "Fixture".into(),
            display_name: String::new(),
            package_full_name: "Fixture_1.0.0.0_x64__abc".into(),
            version: "1.0.0.0".into(),
            publisher: "CN=Fixture".into(),
            install_location: None,
            framework: false,
            resource_package: false,
            non_removable: false,
            system_app: false,
            signature_kind: 3,
            dependencies: vec![],
            package_family_name: "FixtureFamily_abc".into(),
            architecture: "x64".into(),
            publisher_id: "abc".into(),
            resource_id: String::new(),
            bundle: false,
            optional: false,
            development_mode: false,
            status_ok: Some(true),
            status_details: Vec::new(),
            non_removable_known: true,
        };
        for mutate in [
            (|entry: &mut StoreAppEntry| entry.non_removable = true) as fn(&mut StoreAppEntry),
            (|entry: &mut StoreAppEntry| entry.framework = true) as fn(&mut StoreAppEntry),
            (|entry: &mut StoreAppEntry| entry.resource_package = true) as fn(&mut StoreAppEntry),
            (|entry: &mut StoreAppEntry| entry.system_app = true) as fn(&mut StoreAppEntry),
        ] {
            let mut entry = base.clone();
            mutate(&mut entry);
            assert!(validate_store_app_removable(&entry).is_err());
        }
    }

    #[test]
    fn store_app_batch_orders_dependents_before_dependencies() {
        let framework = StoreAppEntry {
            name: "Framework".into(),
            display_name: String::new(),
            package_full_name: "Framework_1".into(),
            version: "1".into(),
            publisher: "CN=Fixture".into(),
            install_location: None,
            framework: false,
            resource_package: false,
            non_removable: false,
            system_app: false,
            signature_kind: 3,
            dependencies: vec![],
            package_family_name: "FixtureFamily_abc".into(),
            architecture: "x64".into(),
            publisher_id: "abc".into(),
            resource_id: String::new(),
            bundle: false,
            optional: false,
            development_mode: false,
            status_ok: Some(true),
            status_details: Vec::new(),
            non_removable_known: true,
        };
        let mut app = framework.clone();
        app.name = "App".into();
        app.package_full_name = "App_1".into();
        app.dependencies = vec![framework.package_full_name.clone()];
        let entries = vec![framework.clone(), app.clone()];
        let ordered = order_store_app_removal_batch(&entries, &entries).unwrap();
        assert_eq!(
            ordered
                .iter()
                .map(|entry| entry.package_full_name.as_str())
                .collect::<Vec<_>>(),
            vec!["App_1", "Framework_1"]
        );
        assert!(
            order_store_app_removal_batch(&entries, std::slice::from_ref(&framework)).is_err(),
            "framework removal alone must reject the installed dependent app"
        );
    }

    #[test]
    fn fallible_process_enumeration_contains_the_current_process() {
        let processes = try_enumerate_running_processes().unwrap();
        assert!(
            processes
                .iter()
                .any(|process| process.process_id == std::process::id())
        );
    }

    #[test]
    fn startup_entries_use_stable_unique_ids_when_present() {
        let entries = enumerate_startup_entries();
        let mut ids = entries
            .iter()
            .map(|entry| entry.id.as_str())
            .collect::<Vec<_>>();
        ids.sort_unstable();
        ids.dedup();
        assert_eq!(ids.len(), entries.len());
    }

    #[test]
    fn windows_tools_catalog_has_reference_twenty_two_and_unique_ids() {
        let tools = windows_tools_catalog();
        assert_eq!(tools.len(), 22);
        let mut ids = tools
            .iter()
            .map(|tool| tool.id.as_str())
            .collect::<Vec<_>>();
        ids.sort_unstable();
        ids.dedup();
        assert_eq!(ids.len(), 22);
        assert!(tools.iter().any(|tool| tool.id == "dism-restore-health"));
        assert!(tools.iter().any(|tool| tool.id == "directx-diagnostic"));
    }

    #[test]
    fn windows_tools_platform_matrix_records_every_tool_without_launching() {
        // Use only the fixed built-in inventory here. The production matrix
        // command intentionally includes validated custom tools, but this test
        // must not depend on the developer machine's optional user store.
        let matrix = wcleaner_core::windows_tools::build_windows_tools_platform_matrix(
            &windows_tools_host_platform(),
            &builtin_windows_tools_status(),
            &[],
            1,
        );
        assert_eq!(
            matrix
                .get("schema_version")
                .and_then(serde_json::Value::as_u64),
            Some(2)
        );
        let tools = matrix
            .get("tools")
            .and_then(serde_json::Value::as_array)
            .expect("matrix tools array");
        assert_eq!(tools.len(), 22);
        assert!(tools.iter().all(|tool| {
            matches!(
                tool.get("launch_result")
                    .and_then(serde_json::Value::as_str),
                Some("not_attempted" | "not_attempted_disabled_unavailable")
            ) && tool
                .get("repair_result")
                .and_then(serde_json::Value::as_str)
                .is_some_and(|result| result != "completed" && !result.is_empty())
                && tool
                    .get("platform_result")
                    .and_then(serde_json::Value::as_str)
                    .is_some_and(|result| {
                        matches!(result, "available_not_launched" | "disabled_unavailable")
                    })
        }));
        let summary = matrix
            .get("summary")
            .and_then(serde_json::Value::as_object)
            .expect("matrix summary");
        let tool_count = summary
            .get("tool_count")
            .and_then(serde_json::Value::as_u64)
            .unwrap();
        let available = summary
            .get("available")
            .and_then(serde_json::Value::as_u64)
            .unwrap();
        let unavailable = summary
            .get("unavailable")
            .and_then(serde_json::Value::as_u64)
            .unwrap();
        assert_eq!(tool_count, 22);
        assert_eq!(available + unavailable, 22);
        assert_eq!(
            summary
                .get("launch_probes_attempted")
                .and_then(serde_json::Value::as_u64),
            Some(0)
        );
    }

    #[test]
    fn registry_delete_validation_rejects_broad_or_root_keys() {
        for path in [
            "HKLM",
            r"HKLM\Software",
            r"HKCU\Software",
            r"HKLM\System\CurrentControlSet",
        ] {
            assert!(matches!(
                validate_registry_delete_path(path),
                Err(RegistryDeleteError::UnsafePath(_))
            ));
        }
        validate_registry_delete_path(r"HKCU\Software\Vendor\Fixture").unwrap();
    }

    #[test]
    fn registry_paths_accept_full_hive_aliases_from_normalized_traces() {
        validate_registry_delete_path(r"HKEY_LOCAL_MACHINE\software\7-zip").unwrap();
        validate_registry_delete_path(r"HKEY_CURRENT_USER\Software\Vendor\Fixture").unwrap();
        for path in [
            r"HKEY_LOCAL_MACHINE\Software",
            r"HKEY_LOCAL_MACHINE\System\CurrentControlSet",
            r"HKEY_USERS\S-1-5-18\Software\Vendor",
        ] {
            assert!(matches!(
                validate_registry_delete_path(path),
                Err(RegistryDeleteError::UnsafePath(_))
            ));
        }
        let (_root, relative) = registry_root_parts(r"HKEY_LOCAL_MACHINE\software\7-zip").unwrap();
        assert_eq!(relative, r"software\7-zip");
        let (_root, relative) = registry_root_parts(r"HKEY_CURRENT_USER\Software\Vendor").unwrap();
        assert_eq!(relative, r"software\vendor");
    }

    #[test]
    fn vendor_uninstall_resolution_rejects_interpreters_and_repair_commands() {
        let mut entry = crate::InstallEntry {
            stable_id: "fixture".into(),
            display_name: "Fixture".into(),
            version: None,
            publisher: None,
            install_location: None,
            uninstall_command: Some("cmd.exe /c echo bad".into()),
            quiet_uninstall_command: None,
            registry_key: None,
            product_id: None,
            owner_sid: None,
            registry_view: None,
            account_scope: crate::AccountScope::Machine,
            kind: crate::InstallKind::Exe,
            size_bytes: None,
            system_component: false,
            hidden: false,
        };
        assert!(matches!(
            resolve_vendor_uninstall_invocation(std::slice::from_ref(&entry), "fixture"),
            Err(VendorUninstallPlanError::UnsafeCommand(_))
        ));
        entry.uninstall_command =
            Some("msiexec.exe /i {00000000-0000-0000-0000-000000000000}".into());
        assert!(matches!(
            resolve_vendor_uninstall_invocation(&[entry.clone()], "fixture"),
            Err(VendorUninstallPlanError::UnsafeCommand(_))
        ));
        entry.uninstall_command =
            Some(r#""C:\WCleanerDefinitelyMissing\uninstall.exe" /uninstall"#.into());
        let missing_program =
            resolve_vendor_uninstall_invocation(&[entry.clone()], "fixture").unwrap_err();
        assert!(
            matches!(
                missing_program,
                VendorUninstallPlanError::UnsafeCommand(ref message)
                    if message.contains("does not exist")
            ),
            "unexpected missing-program error: {missing_program}"
        );
        entry.uninstall_command = None;
        assert!(matches!(
            resolve_vendor_uninstall_invocation(&[entry], "fixture"),
            Err(VendorUninstallPlanError::MissingCommand)
        ));
    }

    #[test]
    fn vendor_maintenance_commands_reject_missing_relative_and_interpreter_actions() {
        let interpreter = validate_vendor_maintenance_command("cmd.exe /c echo bad").unwrap_err();
        assert!(interpreter.contains("interpreter"), "{interpreter}");
        let relative =
            validate_vendor_maintenance_command(r"Vendor\uninstall.exe /change").unwrap_err();
        assert!(relative.contains("not absolute"), "{relative}");
        let missing = validate_vendor_maintenance_command(
            r"C:\WCleanerDefinitelyMissing\maintenance.exe /change",
        )
        .unwrap_err();
        assert!(missing.contains("does not exist"), "{missing}");
        let valid = validate_vendor_maintenance_command(r"C:\Windows\System32\notepad.exe /change")
            .unwrap();
        assert_eq!(valid.program, r"C:\Windows\System32\notepad.exe");
        assert_eq!(valid.arguments, vec!["/change"]);
    }

    #[test]
    fn vendor_resolution_can_prefer_documented_quiet_command() {
        let entry = crate::InstallEntry {
            stable_id: "fixture".into(),
            display_name: "Fixture".into(),
            version: Some("1.0".into()),
            publisher: None,
            install_location: None,
            uninstall_command: Some("msiexec.exe /x{00000000-0000-0000-0000-000000000000}".into()),
            quiet_uninstall_command: Some(
                "msiexec.exe /qn /x{00000000-0000-0000-0000-000000000000}".into(),
            ),
            registry_key: None,
            product_id: Some("{00000000-0000-0000-0000-000000000000}".into()),
            owner_sid: None,
            registry_view: None,
            account_scope: crate::AccountScope::Machine,
            kind: crate::InstallKind::Msi,
            size_bytes: None,
            system_component: false,
            hidden: false,
        };
        let interactive =
            resolve_vendor_uninstall_invocation(std::slice::from_ref(&entry), "fixture").unwrap();
        assert!(!interactive.quiet_command);
        assert!(
            !interactive
                .arguments
                .iter()
                .any(|argument| argument == "/qn")
        );
        let quiet = resolve_vendor_uninstall_invocation_preferring_quiet(
            std::slice::from_ref(&entry),
            "fixture",
        )
        .unwrap();
        assert!(quiet.quiet_command);
        assert!(quiet.arguments.iter().any(|argument| argument == "/qn"));
    }

    #[test]
    fn revalidated_vendor_resolution_rejects_changed_targets() {
        let entry = crate::InstallEntry {
            stable_id: "fixture".into(),
            display_name: "Fixture".into(),
            version: Some("1.0".into()),
            publisher: None,
            install_location: None,
            uninstall_command: Some("msiexec.exe /x{FIXTURE-GUID} /qn".into()),
            quiet_uninstall_command: None,
            registry_key: None,
            product_id: None,
            owner_sid: None,
            registry_view: None,
            account_scope: crate::AccountScope::Machine,
            kind: crate::InstallKind::Msi,
            size_bytes: None,
            system_component: false,
            hidden: false,
        };
        let hash = wcleaner_core::install_entry_identity_hash(&entry);
        let resolved = resolve_revalidated_vendor_uninstall_invocations(
            std::slice::from_ref(&entry),
            &[("fixture".into(), hash)],
        )
        .unwrap();
        assert_eq!(resolved.len(), 1);

        let mut changed = entry;
        changed.version = Some("2.0".into());
        assert!(matches!(
            resolve_revalidated_vendor_uninstall_invocations(
                &[changed],
                &[(
                    "fixture".into(),
                    wcleaner_core::install_entry_identity_hash(&crate::InstallEntry {
                        version: Some("1.0".into()),
                        ..resolved_identity_fixture()
                    })
                )]
            ),
            Err(VendorUninstallPlanError::TargetChanged(_))
        ));
    }

    fn resolved_identity_fixture() -> crate::InstallEntry {
        crate::InstallEntry {
            stable_id: "fixture".into(),
            display_name: "Fixture".into(),
            version: None,
            publisher: None,
            install_location: None,
            uninstall_command: Some("msiexec.exe /x{FIXTURE-GUID} /qn".into()),
            quiet_uninstall_command: None,
            registry_key: None,
            product_id: None,
            owner_sid: None,
            registry_view: None,
            account_scope: crate::AccountScope::Machine,
            kind: crate::InstallKind::Msi,
            size_bytes: None,
            system_component: false,
            hidden: false,
        }
    }

    #[test]
    fn browser_privacy_categories_are_browser_specific() {
        assert_eq!(
            browser_privacy_category_relative_path(&wcleaner_browser::BrowserKind::Edge, "cache")
                .unwrap(),
            "Cache"
        );
        assert_eq!(
            browser_privacy_category_relative_path(
                &wcleaner_browser::BrowserKind::Firefox,
                "history"
            )
            .unwrap(),
            "places.sqlite"
        );
        assert!(
            browser_privacy_category_relative_path(
                &wcleaner_browser::BrowserKind::Firefox,
                "code-cache"
            )
            .is_err()
        );
        assert!(
            browser_privacy_category_relative_path(
                &wcleaner_browser::BrowserKind::InternetExplorer,
                "history"
            )
            .is_err()
        );
    }

    #[test]
    fn cleanup_targets_include_only_direct_children_of_selected_directory() {
        let temp = tempfile::tempdir().unwrap();
        let selected = temp.path().join("selected");
        let child = selected.join("child");
        std::fs::create_dir_all(&child).unwrap();
        std::fs::write(child.join("inside.txt"), b"inside").unwrap();
        std::fs::write(selected.join("top.txt"), b"top").unwrap();
        std::fs::write(temp.path().join("sibling.txt"), b"sibling").unwrap();
        let targets = cleanup_targets_for_path(&selected).unwrap();
        let paths = targets
            .iter()
            .map(|target| match target {
                wcleaner_core::CleanupTarget::File { path }
                | wcleaner_core::CleanupTarget::Directory { path } => path.clone(),
                _ => String::new(),
            })
            .collect::<Vec<_>>();
        assert_eq!(paths.len(), 2);
        assert!(paths.iter().any(|path| path.ends_with("child")));
        assert!(paths.iter().any(|path| path.ends_with("top.txt")));
        assert!(!paths.iter().any(|path| path.ends_with("sibling.txt")));
    }

    #[test]
    fn msi_product_inspection_rejects_invalid_product_code_before_enumeration() {
        let error = inspect_msi_product_installations("not-a-product-guid").unwrap_err();
        assert!(matches!(
            error,
            MsiProductInspectionError::InvalidProductCode(_)
        ));
    }

    #[test]
    fn forced_msi_resolution_uses_product_code_removal_path() {
        let entry = crate::InstallEntry {
            stable_id: "fixture-msi".into(),
            display_name: "Fixture MSI".into(),
            version: Some("1.0".into()),
            publisher: None,
            install_location: None,
            uninstall_command: Some("msiexec.exe /i{12345678-1234-1234-1234-123456789ABC}".into()),
            quiet_uninstall_command: None,
            registry_key: None,
            product_id: Some("{12345678-1234-1234-1234-123456789abc}".into()),
            owner_sid: None,
            registry_view: None,
            account_scope: crate::AccountScope::Machine,
            kind: crate::InstallKind::Msi,
            size_bytes: None,
            system_component: false,
            hidden: false,
        };
        let resolved =
            resolve_forced_msi_uninstall_invocation(std::slice::from_ref(&entry), "fixture-msi")
                .unwrap();
        assert!(std::path::Path::new(&resolved.program).is_absolute());
        assert!(
            resolved
                .program
                .to_ascii_lowercase()
                .ends_with(r"system32\msiexec.exe")
                || resolved
                    .program
                    .to_ascii_lowercase()
                    .ends_with(r"sysnative\msiexec.exe"),
            "forced MSI removal must use the fixed system Windows Installer binary: {}",
            resolved.program
        );
        assert_eq!(
            resolved.arguments,
            vec![
                "/x{12345678-1234-1234-1234-123456789ABC}",
                "/qn",
                "/norestart"
            ]
        );
        assert!(resolved.windows_installer);
        assert!(
            resolved.quiet_command,
            "forced removal must never depend on interactive msiexec UI"
        );

        let hash = wcleaner_core::install_entry_identity_hash(&entry);
        let revalidated = resolve_revalidated_forced_msi_uninstall_invocations(
            std::slice::from_ref(&entry),
            &[("fixture-msi".into(), hash)],
        )
        .unwrap();
        assert_eq!(revalidated.len(), 1);
    }

    #[test]
    fn forced_msi_resolution_rejects_non_msi_and_invalid_product_codes() {
        let mut entry = crate::InstallEntry {
            stable_id: "fixture-msi".into(),
            display_name: "Fixture MSI".into(),
            version: None,
            publisher: None,
            install_location: None,
            uninstall_command: Some("msiexec.exe /i{12345678-1234-1234-1234-123456789ABC}".into()),
            quiet_uninstall_command: None,
            registry_key: None,
            product_id: None,
            owner_sid: None,
            registry_view: None,
            account_scope: crate::AccountScope::Machine,
            kind: crate::InstallKind::Msi,
            size_bytes: None,
            system_component: false,
            hidden: false,
        };
        assert!(matches!(
            resolve_forced_msi_uninstall_invocation(std::slice::from_ref(&entry), "fixture-msi"),
            Err(VendorUninstallPlanError::MissingOrInvalidProductCode)
        ));
        entry.product_id = Some("not-a-guid".into());
        assert!(matches!(
            resolve_forced_msi_uninstall_invocation(std::slice::from_ref(&entry), "fixture-msi"),
            Err(VendorUninstallPlanError::MissingOrInvalidProductCode)
        ));
        entry.product_id = Some("{12345678-1234-1234-1234-123456789ABC}".into());
        entry.kind = crate::InstallKind::Exe;
        assert!(matches!(
            resolve_forced_msi_uninstall_invocation(std::slice::from_ref(&entry), "fixture-msi"),
            Err(VendorUninstallPlanError::UnsafeCommand(_))
        ));
    }

    #[test]
    fn vendor_command_parser_preserves_quoted_paths_and_flags_repair() {
        let parsed = parse_vendor_uninstall_command(
            r#""C:\Program Files\Fixture App\unins000.exe" /VERYSILENT"#,
        )
        .unwrap();
        assert_eq!(parsed.program, r"C:\Program Files\Fixture App\unins000.exe");
        assert_eq!(parsed.arguments, vec!["/VERYSILENT"]);
        assert_eq!(parsed.action, VendorUninstallAction::Uninstall);

        let uninstall =
            parse_vendor_uninstall_command(r#"msiexec.exe /x{FIXTURE-GUID} /qn"#).unwrap();
        assert!(uninstall.windows_installer);
        assert_eq!(uninstall.action, VendorUninstallAction::Uninstall);

        let repair = parse_vendor_uninstall_command(r#"msiexec.exe /i{FIXTURE-GUID}"#).unwrap();
        assert_eq!(repair.action, VendorUninstallAction::RepairOrModify);
        let mixed = parse_vendor_uninstall_command(r#"msiexec.exe /x{FIXTURE-GUID} /f"#).unwrap();
        assert_eq!(mixed.action, VendorUninstallAction::RepairOrModify);
        let ambiguous = parse_vendor_uninstall_command(r#"msiexec.exe {FIXTURE-GUID}"#).unwrap();
        assert_eq!(ambiguous.action, VendorUninstallAction::Ambiguous);
    }

    #[test]
    fn builtin_console_tools_keep_the_console_open_after_exit() {
        let invocation = WindowsToolLaunchInvocation {
            tool_id: "network-information".into(),
            program: r"C:\Windows\System32\ipconfig.exe".into(),
            arguments: vec!["/all".into()],
            requires_elevation: false,
            changes_system_state: false,
            capability_changes_system_state: false,
            confirmation_required: false,
            console_backed: true,
            repair_capable: false,
            side_effect: String::new(),
            completion_behavior: String::new(),
            launch_is_completion: false,
            check_disk_mode: wcleaner_core::windows_tools::CheckDiskMode::ReadOnly,
            check_disk_volume: None,
        };
        let (program, line) = crate::console_tool_command(&invocation);
        assert!(
            program.to_ascii_lowercase().ends_with("cmd.exe"),
            "{program}"
        );
        assert!(line.contains("/d /k"), "{line}");
        assert!(
            line.contains(r#""C:\Windows\System32\ipconfig.exe" /all"#),
            "{line}"
        );

        let custom = WindowsToolLaunchInvocation {
            tool_id: "fixture-tool".into(),
            program: r"C:\Tools\fixture.exe".into(),
            arguments: vec!["--read-only".into()],
            ..invocation
        };
        let (program, line) = crate::console_tool_command(&custom);
        assert_eq!(program, r"C:\Tools\fixture.exe");
        assert_eq!(line, r#""C:\Tools\fixture.exe" --read-only"#);
    }

    #[test]
    fn console_windows_tools_get_a_visible_console() {
        let tools = windows_tools_catalog();
        for id in [
            "network-information",
            "netstat",
            "check-disk",
            "system-file-checker",
            "dism-restore-health",
            "flush-dns",
        ] {
            assert!(
                tools
                    .iter()
                    .find(|tool| tool.id == id)
                    .unwrap()
                    .console_backed,
                "{id} must be console-backed"
            );
        }
        assert!(
            !tools
                .iter()
                .find(|tool| tool.id == "system-information")
                .unwrap()
                .console_backed
        );
    }

    #[test]
    fn hunter_matching_uses_longest_install_location_without_sibling_matches() {
        let mut outer = resolved_identity_fixture();
        outer.stable_id = "outer".into();
        outer.install_location = Some(r"C:\Program Files\Fixture".into());
        let mut inner = resolved_identity_fixture();
        inner.stable_id = "inner".into();
        inner.install_location = Some(r"C:\Program Files\Fixture\Nested".into());
        let entries = vec![outer, inner];
        let nested = crate::hunter_matches_for_path(
            r"c:\program files\fixture\nested\bin\app.exe",
            &entries,
        );
        assert_eq!(
            nested.first().map(|matched| matched.stable_id.as_str()),
            Some("inner")
        );
        assert_eq!(nested.len(), 2);
        assert!(
            crate::hunter_matches_for_path(r"c:\program files\fixture-other\app.exe", &entries)
                .is_empty()
        );
    }

    #[test]
    fn hunter_matching_requires_install_location_evidence() {
        let mut entry = resolved_identity_fixture();
        entry.install_location = None;
        let entries = vec![entry];
        assert!(
            crate::hunter_matches_for_path(
                r"C:\Program Files\Steam\bin\cef\steamwebhelper.exe",
                &entries
            )
            .is_empty()
        );
    }

    #[test]
    fn ipc_randomness_has_expected_shape_and_changes() {
        let first = ipc_random_hex(32).unwrap();
        let second = ipc_random_hex(32).unwrap();
        assert_eq!(first.len(), 64);
        assert_ne!(first, second);
        assert!(first.chars().all(|character| character.is_ascii_hexdigit()));
    }

    #[test]
    fn security_metadata_round_trips_owner_group_and_dacl_sddl() {
        let temp = tempfile::tempdir().unwrap();
        let file = temp.path().join("metadata.txt");
        std::fs::write(&file, "data").unwrap();
        let io = WindowsSecurityMetadataIo;
        let sddl = io.capture_security_descriptor(&file).unwrap();
        assert!(sddl.starts_with("O:"));
        assert!(sddl.contains("D:"));
        io.apply_security_descriptor(&file, &sddl).unwrap();
        let applied = io.capture_security_descriptor(&file).unwrap();
        io.apply_security_descriptor(&file, &applied).unwrap();
        assert_eq!(io.capture_security_descriptor(&file).unwrap(), applied);
    }

    #[test]
    fn windows_file_backup_round_trips_security_metadata_on_disposable_fixture() {
        struct AllowSpace;
        impl wcleaner_backup::DiskSpaceProbe for AllowSpace {
            fn ensure_free_space(
                &self,
                _vault: &std::path::Path,
                _required_bytes: u64,
            ) -> Result<(), String> {
                Ok(())
            }
        }

        let temp = tempfile::tempdir().unwrap();
        let source = temp.path().join("secured-fixture.txt");
        std::fs::write(&source, "sensitive synthetic data").unwrap();
        let vault = temp.path().join("vault");
        let target = wcleaner_core::CleanupTarget::File {
            path: source.display().to_string(),
        };
        let manifest = wcleaner_backup::quarantine_path_with_security(
            &source,
            &vault,
            "op-security-fixture",
            &target,
            10,
            &AllowSpace,
            Some(&WindowsSecurityMetadataIo),
        )
        .unwrap();
        assert!(manifest.root_security_descriptor_sddl.is_some());
        assert!(!source.exists());
        wcleaner_backup::restore_backup_with_security(
            &vault,
            &manifest.backup_id,
            None,
            Some(&WindowsSecurityMetadataIo),
        )
        .unwrap();
        assert_eq!(
            std::fs::read_to_string(&source).unwrap(),
            "sensitive synthetic data"
        );
    }

    #[test]
    fn protected_vault_acl_can_be_applied_to_a_disposable_directory() {
        let temp = tempfile::tempdir().unwrap();
        let vault = temp.path().join("vault");
        ensure_protected_backup_vault(&vault).unwrap();
        assert!(vault.is_dir());
        let sddl = WindowsSecurityMetadataIo
            .capture_security_descriptor(&vault)
            .unwrap();
        assert!(
            sddl.starts_with("O:BA"),
            "protected vault owner must be Builtin Administrators: {sddl}"
        );
    }

    #[test]
    fn vault_prepared_by_another_account_is_moved_aside() {
        let temp = tempfile::tempdir().unwrap();
        let vault = temp.path().join("vault");
        std::fs::create_dir_all(vault.join("backups")).unwrap();
        std::fs::write(vault.join("backups").join("planted.txt"), b"x").unwrap();
        // Builtin Users stands in for an account without admin rights.
        let done = std::process::Command::new("icacls")
            .arg(&vault)
            .args(["/setowner", "*S-1-5-32-545"])
            .output()
            .unwrap();
        assert!(done.status.success(), "{done:?}");

        ensure_protected_backup_vault(&vault).unwrap();
        assert!(directory_is_empty(&vault).unwrap());
        let aside = std::fs::read_dir(temp.path())
            .unwrap()
            .map(|entry| entry.unwrap().path())
            .find(|path| path != &vault)
            .unwrap();
        assert!(aside.join("backups").join("planted.txt").is_file());

        // A vault of our own keeps its backups.
        std::fs::write(vault.join("kept.txt"), b"x").unwrap();
        ensure_protected_backup_vault(&vault).unwrap();
        assert!(vault.join("kept.txt").is_file());
    }

    #[test]
    fn service_programs_are_registered_in_quotes() {
        assert_eq!(
            service_command_line(r"C:\Program Files\Fixture\service.exe"),
            r#""C:\Program Files\Fixture\service.exe""#
        );
        assert!(
            validate_service_addition_input("Fixture", "Fixture", r#"C:\a" -x "b.exe"#, 3)
                .unwrap_err()
                .contains("quotes")
        );
    }

    #[test]
    fn both_revocation_codes_count_as_revoked() {
        assert_eq!(signature_status(0x8009_2010), "Revoked");
        assert_eq!(signature_status(0x800B_010C), "Revoked");
        // A missing revocation list is not a revocation.
        assert_ne!(signature_status(0x8009_2012), "Revoked");
        assert_ne!(signature_status(0x8009_2013), "Revoked");
        let system =
            authenticode_signature(std::path::Path::new(&windows_installer_executable_path()))
                .unwrap();
        assert_eq!(system.status, "Valid");
    }

    #[test]
    fn protected_vault_rejects_junction_preplanting() {
        let temp = tempfile::tempdir().unwrap();
        let target = temp.path().join("target");
        std::fs::create_dir_all(&target).unwrap();
        let link = temp.path().join("vault-link");
        create_junction(&link, &target.display().to_string()).unwrap();
        assert!(path_is_reparse_point(&link));
        let error = ensure_protected_backup_vault(&link).unwrap_err();
        assert!(
            error.to_string().contains("reparse"),
            "unexpected error: {error}"
        );
    }

    #[test]
    fn protected_vault_rejects_reparse_ancestor_preplanting() {
        let temp = tempfile::tempdir().unwrap();
        let target = temp.path().join("target-root");
        std::fs::create_dir_all(&target).unwrap();
        let link_root = temp.path().join("linked-root");
        create_junction(&link_root, &target.display().to_string()).unwrap();
        let error = ensure_protected_backup_vault(&link_root.join("vault")).unwrap_err();
        assert!(
            error.to_string().contains("reparse"),
            "unexpected error: {error}"
        );
    }

    #[test]
    fn machine_marker_reads_missing_values_without_confusing_access_errors() {
        let absent = read_machine_wcleaner_marker("WCleanerDefinitelyAbsentTestMarker")
            .expect("missing HKLM marker reads should be safe absent state");
        assert_eq!(absent, None);
        assert!(read_machine_wcleaner_marker("bad\u{0}name").is_err());
        assert!(write_machine_wcleaner_marker("good", "bad\u{0}data").is_err());
    }

    #[test]
    fn install_listing_revalidation_rejects_changed_missing_and_system_entries() {
        let entry = InstallEntry {
            stable_id: "fixture".into(),
            display_name: "Fixture".into(),
            version: Some("1.0".into()),
            publisher: None,
            install_location: None,
            uninstall_command: None,
            quiet_uninstall_command: None,
            registry_key: Some(r"HKCU\Software\Fixture".into()),
            product_id: None,
            owner_sid: None,
            registry_view: Some(RegistryView::X64),
            account_scope: AccountScope::CurrentUser,
            kind: InstallKind::Exe,
            size_bytes: None,
            system_component: false,
            hidden: false,
        };
        let hash = wcleaner_core::install_entry_identity_hash(&entry);
        let entries = vec![entry.clone()];
        assert!(revalidate_install_listing_entry(&entries, "fixture", &hash).is_ok());
        assert!(
            revalidate_install_listing_entry(&entries, "fixture", "wrong-hash")
                .unwrap_err()
                .contains("identity changed")
        );
        assert!(
            revalidate_install_listing_entry(&entries, "missing", &hash)
                .unwrap_err()
                .contains("disappeared")
        );
        let mut system = entry.clone();
        system.system_component = true;
        let system_hash = wcleaner_core::install_entry_identity_hash(&system);
        assert!(
            revalidate_install_listing_entry(&[system], "fixture", &system_hash)
                .unwrap_err()
                .contains("system component")
        );
    }

    struct MemoryServiceConfig {
        start_types: std::collections::BTreeMap<String, u32>,
        set_calls: Vec<(String, u32)>,
        corrupt_after_set: bool,
    }

    impl ServiceConfigIo for MemoryServiceConfig {
        fn query_start_type(&mut self, service_name: &str) -> Result<u32, String> {
            if self.corrupt_after_set && !self.set_calls.is_empty() {
                return Ok(99);
            }
            self.start_types
                .get(service_name)
                .copied()
                .ok_or_else(|| "service not found".into())
        }

        fn set_start_type(&mut self, service_name: &str, start_type: u32) -> Result<(), String> {
            if !self.start_types.contains_key(service_name) {
                return Err("service not found".into());
            }
            self.set_calls.push((service_name.into(), start_type));
            if !self.corrupt_after_set {
                self.start_types.insert(service_name.into(), start_type);
            }
            Ok(())
        }
    }

    fn memory_service(start_type: u32) -> MemoryServiceConfig {
        MemoryServiceConfig {
            start_types: [("FixtureSvc".to_string(), start_type)]
                .into_iter()
                .collect(),
            set_calls: vec![],
            corrupt_after_set: false,
        }
    }

    #[test]
    fn service_start_type_change_round_trips_and_records_original() {
        let mut io = memory_service(crate::SERVICE_START_TYPE_AUTOMATIC);
        let result = crate::change_service_start_type(
            &mut io,
            "FixtureSvc",
            crate::SERVICE_START_TYPE_DISABLED,
        )
        .unwrap();
        assert_eq!(result["changed"], serde_json::json!(true));
        assert_eq!(
            result["original_start_type"],
            serde_json::json!(crate::SERVICE_START_TYPE_AUTOMATIC)
        );
        assert_eq!(
            io.set_calls,
            vec![("FixtureSvc".into(), crate::SERVICE_START_TYPE_DISABLED)]
        );
    }

    #[test]
    fn service_start_type_noop_when_already_desired() {
        let mut io = memory_service(crate::SERVICE_START_TYPE_MANUAL);
        let result = crate::change_service_start_type(
            &mut io,
            "FixtureSvc",
            crate::SERVICE_START_TYPE_MANUAL,
        )
        .unwrap();
        assert_eq!(
            result["status"],
            serde_json::json!("already_in_desired_state")
        );
        assert!(io.set_calls.is_empty());
    }

    #[test]
    fn protected_service_start_type_change_is_refused_before_query() {
        let mut io = memory_service(crate::SERVICE_START_TYPE_AUTOMATIC);
        io.start_types
            .insert("EventLog".into(), crate::SERVICE_START_TYPE_AUTOMATIC);
        let error = crate::change_service_start_type(
            &mut io,
            "EventLog",
            crate::SERVICE_START_TYPE_DISABLED,
        )
        .unwrap_err();
        assert!(error.contains("protected"));
        assert!(io.set_calls.is_empty());
    }

    #[test]
    fn boot_and_system_start_types_are_not_user_controllable() {
        let mut io = memory_service(crate::SERVICE_START_TYPE_AUTOMATIC);
        for start_type in [0, 1, 99] {
            assert!(crate::change_service_start_type(&mut io, "FixtureSvc", start_type).is_err());
        }
        assert!(io.set_calls.is_empty());
    }

    #[test]
    fn service_start_type_verification_failure_is_reported() {
        let mut io = memory_service(crate::SERVICE_START_TYPE_AUTOMATIC);
        io.corrupt_after_set = true;
        let error = crate::change_service_start_type(
            &mut io,
            "FixtureSvc",
            crate::SERVICE_START_TYPE_DISABLED,
        )
        .unwrap_err();
        assert!(error.contains("verification failed"));
    }

    #[test]
    fn service_names_reject_separators_and_control_characters() {
        assert!(valid_service_name("FixtureSvc"));
        assert!(!valid_service_name(""));
        assert!(!valid_service_name("bad/name"));
        assert!(!valid_service_name("bad\name"));
        assert!(!valid_service_name(
            "bad
name"
        ));
    }

    struct MemoryScheduledTasks {
        states: std::collections::BTreeMap<(String, String), String>,
        set_calls: Vec<(String, String, bool)>,
    }

    impl ScheduledTaskIo for MemoryScheduledTasks {
        fn query_task_state(&mut self, task_path: &str, task_name: &str) -> Result<String, String> {
            self.states
                .get(&(task_path.into(), task_name.into()))
                .cloned()
                .ok_or_else(|| "task not found".into())
        }

        fn set_task_enabled(
            &mut self,
            task_path: &str,
            task_name: &str,
            enabled: bool,
        ) -> Result<(), String> {
            let key = (task_path.into(), task_name.into());
            if !self.states.contains_key(&key) {
                return Err("task not found".into());
            }
            self.set_calls
                .push((task_path.into(), task_name.into(), enabled));
            self.states
                .insert(key, if enabled { "Ready" } else { "Disabled" }.into());
            Ok(())
        }
    }

    fn memory_task(state: &str) -> MemoryScheduledTasks {
        MemoryScheduledTasks {
            states: [((r"\Fixture\".into(), "FixtureTask".into()), state.into())]
                .into_iter()
                .collect(),
            set_calls: vec![],
        }
    }

    #[test]
    fn scheduled_task_disable_round_trips_and_records_original_state() {
        let mut io = memory_task("Ready");
        let result =
            crate::change_scheduled_task_enabled(&mut io, r"\Fixture\", "FixtureTask", false)
                .unwrap();
        assert_eq!(result["changed"], serde_json::json!(true));
        assert_eq!(result["original_state"], serde_json::json!("Ready"));
        assert_eq!(result["verified_state"], serde_json::json!("Disabled"));
        assert_eq!(
            io.set_calls,
            vec![(r"\Fixture\".into(), "FixtureTask".into(), false)]
        );
    }

    #[test]
    fn scheduled_task_noop_when_already_in_desired_state() {
        let mut io = memory_task("Disabled");
        let result =
            crate::change_scheduled_task_enabled(&mut io, r"\Fixture\", "FixtureTask", false)
                .unwrap();
        assert_eq!(
            result["status"],
            serde_json::json!("already_in_desired_state")
        );
        assert!(io.set_calls.is_empty());
    }

    #[test]
    fn protected_scheduled_task_state_change_is_refused_before_query() {
        let mut io = memory_task("Ready");
        io.states.insert(
            (r"\Microsoft\Windows\Defender\".into(), "Scan".into()),
            "Ready".into(),
        );
        let error = crate::change_scheduled_task_enabled(
            &mut io,
            r"\Microsoft\Windows\Defender\",
            "Scan",
            false,
        )
        .unwrap_err();
        assert!(error.contains("protected"));
        assert!(io.set_calls.is_empty());
    }

    #[test]
    fn scheduled_task_identities_reject_control_and_separator_names() {
        assert!(valid_scheduled_task_identity(r"\Fixture\", "Fixture Task"));
        assert!(!valid_scheduled_task_identity(r"\Fixture\", ""));
        assert!(!valid_scheduled_task_identity("", "Fixture"));
        assert!(!valid_scheduled_task_identity(r"\Fixture\", "bad/name"));
        for pattern in ["Foo*", "Fo?", "Foo[1]"] {
            assert!(!valid_scheduled_task_identity(r"\Fixture\", pattern));
            assert!(!valid_scheduled_task_identity(
                &format!(r"\{pattern}\"),
                "Fixture"
            ));
        }
        assert!(
            remove_scheduled_task(r"\Microsoft\Windows\Fixture\", "Fixture")
                .unwrap_err()
                .contains("protected")
        );
    }

    #[test]
    fn startup_auxiliary_protection_policy_covers_windows_and_security_items() {
        assert_eq!(
            service_protection_reason("EventLog"),
            Some("essential Windows or security service")
        );
        assert_eq!(
            service_protection_reason("WdNisSvc"),
            Some("Microsoft security service")
        );
        assert_eq!(service_protection_reason("FixtureSvc"), None);
        assert_eq!(
            scheduled_task_protection_reason(r"\Microsoft\Windows\Defender\", "Scan"),
            Some("Microsoft platform task")
        );
        assert_eq!(
            scheduled_task_protection_reason(r"\Fixture\", "defender custom"),
            Some("Microsoft security task")
        );
        assert_eq!(
            scheduled_task_protection_reason(r"\Fixture\", "custom"),
            None
        );
    }

    #[test]
    fn service_and_task_inventory_parsers_handle_single_or_multiple_rows() {
        let services = parse_service_entries_json(serde_json::json!({
            "Name": "FixtureSvc",
            "DisplayName": "Fixture Service",
            "State": "Running",
            "StartMode": "Auto",
            "PathName": r"C:\Fixture\svc.exe",
            "Publisher": "Fixture Corp",
            "StartName": "LocalSystem",
            "ProcessId": 123
        }));
        assert_eq!(services.len(), 1);
        assert_eq!(services[0].process_id, Some(123));
        assert_eq!(services[0].publisher.as_deref(), Some("Fixture Corp"));

        let tasks = parse_scheduled_task_entries_json(serde_json::json!([
            {"TaskName":"B","TaskPath":"\\","State":"Ready","Author":null,"Description":null},
            {"TaskName":"A","TaskPath":"\\","State":"Disabled","Author":"Fixture","Description":"test"}
        ]));
        assert_eq!(tasks.len(), 2);
        assert_eq!(tasks[0].task_name, "A");
        // ConvertTo-Json writes the state enum as a number.
        let tasks = parse_scheduled_task_entries_json(serde_json::json!([
            {"TaskName":"A","TaskPath":"\\","State":1},
            {"TaskName":"B","TaskPath":"\\","State":3},
            {"TaskName":"C","TaskPath":"\\"}
        ]));
        let states = tasks
            .iter()
            .map(|task| task.state.as_str())
            .collect::<Vec<_>>();
        assert_eq!(states, ["Disabled", "Ready", "Unknown"]);
    }

    #[test]
    fn local_offset_is_a_real_time_zone_shift() {
        let offset = local_offset_seconds(1_798_000_000).unwrap();
        assert!(offset.abs() <= 14 * 3600 && offset % 900 == 0);
        assert!(local_offset_seconds(u64::MAX).is_none());
    }

    #[test]
    fn windows_tool_catalog_ids_are_unique_and_side_effects_are_explicit() {
        let tools = windows_tools_catalog();
        assert_eq!(tools.len(), 22);
        let mut ids = tools
            .iter()
            .map(|tool| tool.id.as_str())
            .collect::<Vec<_>>();
        ids.sort_unstable();
        ids.dedup();
        assert_eq!(ids.len(), tools.len());
        assert!(tools.iter().all(|tool| !tool.side_effect.trim().is_empty()));
        assert!(
            tools
                .iter()
                .any(|tool| tool.changes_system_state && tool.requires_elevation)
        );
    }

    #[test]
    fn machine_fingerprint_is_stable_and_nonempty() {
        let io = WindowsRegistryBackupIo::default();
        let first = wcleaner_backup::registry::RegistryBackupIo::machine_fingerprint(&io);
        let second = wcleaner_backup::registry::RegistryBackupIo::machine_fingerprint(&io);
        assert_eq!(first, second);
        assert!(first.len() >= 32);
    }

    fn vendor_fixture_entry(uninstall_command: String) -> InstallEntry {
        InstallEntry {
            stable_id: "fixture".into(),
            display_name: "Fixture".into(),
            version: Some("1.0".into()),
            publisher: Some("Fixture Corp".into()),
            install_location: None,
            uninstall_command: Some(uninstall_command),
            quiet_uninstall_command: None,
            registry_key: None,
            product_id: None,
            owner_sid: None,
            registry_view: None,
            account_scope: AccountScope::Machine,
            kind: InstallKind::Exe,
            size_bytes: None,
            system_component: false,
            hidden: false,
        }
    }

    #[cfg(not(feature = "store-channel"))]
    #[test]
    fn unsigned_uninstaller_runs_only_with_approval_of_its_exact_content() {
        let temp = tempfile::tempdir().unwrap();
        let program = temp.path().join("unsigned-uninstall.exe");
        // The test binary itself is a real program without a signature.
        std::fs::copy(std::env::current_exe().unwrap(), &program).unwrap();
        let entry = vendor_fixture_entry(format!("\"{}\" /uninstall", program.display()));
        let resolve = || {
            resolve_vendor_uninstall_invocation(std::slice::from_ref(&entry), "fixture").unwrap()
        };
        let mut invocation = resolve();
        assert_eq!(invocation.executable.signature_status, "NotSigned");
        let sha256 = invocation.unsigned_sha256().unwrap().to_string();
        assert!(revalidate_vendor_uninstall_invocation(&invocation).is_err());
        invocation.approved_unsigned_sha256 = Some("0".repeat(64));
        assert!(revalidate_vendor_uninstall_invocation(&invocation).is_err());
        invocation.approved_unsigned_sha256 = Some(sha256.clone());
        let pinned = revalidate_vendor_uninstall_invocation(&invocation).unwrap();

        // Between this check and the launch nobody can swap the program, but
        // Windows can start it.
        assert!(
            std::fs::OpenOptions::new()
                .append(true)
                .open(&program)
                .is_err()
        );
        assert!(std::fs::rename(&program, temp.path().join("other.exe")).is_err());
        let started = std::process::Command::new(&program)
            .arg("--list")
            .output()
            .unwrap();
        assert!(started.status.success());
        drop(pinned);

        // The same approval does not cover the file after it changes, even
        // when the changed file is resolved again.
        let mut file = std::fs::OpenOptions::new()
            .append(true)
            .open(&program)
            .unwrap();
        std::io::Write::write_all(&mut file, b"changed").unwrap();
        drop(file);
        assert!(revalidate_vendor_uninstall_invocation(&invocation).is_err());
        let mut changed = resolve();
        changed.approved_unsigned_sha256 = Some(sha256);
        assert!(revalidate_vendor_uninstall_invocation(&changed).is_err());
    }

    #[test]
    fn approval_never_covers_a_bad_signature() {
        for status in [
            "HashMismatch",
            "Distrusted",
            "Revoked",
            "NotTrusted",
            "Invalid",
        ] {
            let sha256 = "a".repeat(64);
            let binding = VendorExecutableBinding {
                canonical_path: r"C:\Fixture\uninstall.exe".into(),
                sha256: sha256.clone(),
                signature_status: status.into(),
                signer_thumbprint: None,
                volume_serial_number: 1,
                file_index_high: 0,
                file_index_low: 1,
                size_bytes: 1,
            };
            assert!(
                validate_vendor_executable_trust(&binding, Some(&sha256)).is_err(),
                "{status} must stay refused"
            );
        }
    }

    #[test]
    fn signature_data_is_found_in_the_program_header() {
        let image = |magic: u16, directories: usize, certificate_size: u32| {
            let mut bytes = vec![0_u8; 512];
            bytes[..2].copy_from_slice(b"MZ");
            bytes[60] = 64;
            bytes[64..68].copy_from_slice(b"PE\0\0");
            bytes[88..90].copy_from_slice(&magic.to_le_bytes());
            let start = 88 + directories;
            bytes[start - 4] = 16;
            bytes[start + 36..start + 40].copy_from_slice(&certificate_size.to_le_bytes());
            std::io::Cursor::new(bytes)
        };
        for (magic, directories) in [(0x010b, 96), (0x020b, 112)] {
            assert_eq!(
                pe_has_signature_data(&mut image(magic, directories, 0)).unwrap(),
                Some(false)
            );
            assert_eq!(
                pe_has_signature_data(&mut image(magic, directories, 8)).unwrap(),
                Some(true)
            );
        }
        let mut other = std::io::Cursor::new(vec![0_u8; 128]);
        assert_eq!(pe_has_signature_data(&mut other).unwrap(), None);
    }

    #[test]
    fn vendor_binding_binds_review_targets_and_rejects_untrusted_or_redirected_launches() {
        let temp = tempfile::tempdir().unwrap();
        let source = std::path::Path::new(r"C:\Windows\System32\notepad.exe");
        assert!(source.is_file());
        let program = temp.path().join("vendor-uninstall.exe");
        std::fs::copy(source, &program).unwrap();
        let command = format!("\"{}\" /uninstall", program.display());
        let entry = vendor_fixture_entry(command.clone());
        let invocation =
            resolve_vendor_uninstall_invocation(std::slice::from_ref(&entry), "fixture").unwrap();
        assert_eq!(invocation.executable.signature_status, "Valid");
        assert!(invocation.executable.signer_thumbprint.is_some());
        assert_eq!(invocation.executable.sha256.len(), 64);
        drop(revalidate_vendor_uninstall_invocation(&invocation).unwrap());

        let mut tampered = std::fs::OpenOptions::new()
            .append(true)
            .open(&program)
            .unwrap();
        std::io::Write::write_all(&mut tampered, b"tampered").unwrap();
        drop(tampered);
        let error = revalidate_vendor_uninstall_invocation(&invocation).unwrap_err();
        assert!(
            error.contains("revalidation") || error.contains("changed"),
            "unexpected revalidation error: {error}"
        );
        let tampered_invocation =
            resolve_vendor_uninstall_invocation(std::slice::from_ref(&entry), "fixture")
                .expect("read-only review can still report a changed signed file");
        assert_ne!(
            tampered_invocation.executable.signature_status, "Valid",
            "tampered executable must no longer have a valid signature"
        );
        let error = revalidate_vendor_uninstall_invocation(&tampered_invocation).unwrap_err();
        assert!(
            error.contains("trusted publisher") || error.contains("signature"),
            "unexpected tampered launch error: {error}"
        );

        let unsigned = temp.path().join("unsigned.exe");
        std::fs::write(&unsigned, b"MZ-not-signed").unwrap();
        let unsigned_entry = vendor_fixture_entry(format!("\"{}\" /uninstall", unsigned.display()));
        let unsigned_invocation = resolve_vendor_uninstall_invocation(&[unsigned_entry], "fixture")
            .expect("read-only review must not fail for an unsigned legacy launcher");
        assert_ne!(unsigned_invocation.executable.signature_status, "Valid");
        let error = revalidate_vendor_uninstall_invocation(&unsigned_invocation).unwrap_err();
        assert!(
            error.contains("trusted publisher"),
            "unexpected unsigned launch error: {error}"
        );
        assert_eq!(
            unsigned_invocation.unsigned_sha256(),
            None,
            "a file that is not a readable program cannot be approved as unsigned"
        );

        let real = temp.path().join("real-target");
        std::fs::create_dir(&real).unwrap();
        std::fs::copy(source, real.join("vendor.exe")).unwrap();
        let link = temp.path().join("linked-target");
        create_junction(&link, &real.display().to_string()).unwrap();
        let redirected_entry = vendor_fixture_entry(format!(
            "\"{}\" /uninstall",
            link.join("vendor.exe").display()
        ));
        let error =
            resolve_vendor_uninstall_invocation(&[redirected_entry], "fixture").unwrap_err();
        assert!(
            matches!(&error, VendorUninstallPlanError::UnsafeCommand(message) if message.contains("redirected") || message.contains("reparse")),
            "unexpected redirected error: {error}"
        );
    }

    #[test]
    fn a_refused_look_at_other_accounts_is_no_gap_for_this_user() {
        let answer = |status: Option<u32>| super::MsiContextRecordScan {
            saw_success: false,
            records: vec![],
            error_status: status,
        };
        let denied = Some(super::ERROR_ACCESS_DENIED.0);
        for (everyone, own, unread, gaps) in [
            (None, None, false, 0),
            (denied, None, true, 0),
            // The user's own products are unreadable too.
            (denied, denied, true, 2),
            // Any other failure is still a gap.
            (Some(1610), None, false, 2),
        ] {
            let mut issues = vec![];
            let found = super::collect_msi_products(&mut vec![], &mut issues, |context, all| {
                answer(match (context, all) {
                    (super::MSIINSTALLCONTEXT_MACHINE, _) => None,
                    (_, true) => everyone,
                    (_, false) => own,
                })
            });
            assert_eq!((found, issues.len()), (unread, gaps), "{issues:?}");
        }
        let mut issues = vec![];
        super::collect_msi_products(&mut vec![], &mut issues, |context, _| {
            answer(denied.filter(|_| context == super::MSIINSTALLCONTEXT_MACHINE))
        });
        assert_eq!(issues.len(), 1, "the computer's own list must be readable");
    }

    #[test]
    fn desktop_install_discovery_fixture_marks_partial_msi_enumeration_incomplete() {
        let complete = DesktopInstallDiscoveryFixture::new(Vec::new());
        let discovery = desktop_install_discovery_from_fixture_document(&complete).unwrap();
        assert!(discovery.is_complete());

        let mut partial = DesktopInstallDiscoveryFixture::new(Vec::new());
        partial.msi_enumeration_issues.push(MsiEnumerationIssue {
            context: MsiInstallContext::Machine,
            user_scope: MsiEnumerationUserScope::Machine,
            status: 5,
        });
        let discovery = desktop_install_discovery_from_fixture_document(&partial).unwrap();
        assert!(!discovery.is_complete());
        assert!(
            discovery
                .issues
                .iter()
                .any(|issue| issue.contains("msi enumeration incomplete"))
        );
    }

    #[test]
    fn vendor_resolution_rejects_ambiguous_and_non_regular_paths() {
        let temp = tempfile::tempdir().unwrap();
        let directory_named_exe = temp.path().join("folder.exe");
        std::fs::create_dir(&directory_named_exe).unwrap();
        for command in [
            r"vendor.exe /uninstall".to_string(),
            r"C:\Program Files\Fixture\..\evil.exe /uninstall".to_string(),
            r"\\server\share\vendor.exe /uninstall".to_string(),
            r"C:\Program Files\Fixture\vendor.exe:stream /uninstall".to_string(),
            format!("\"{}\" /uninstall", directory_named_exe.display()),
        ] {
            let entry = vendor_fixture_entry(command);
            let error = resolve_vendor_uninstall_invocation(&[entry], "fixture").unwrap_err();
            assert!(
                matches!(&error, VendorUninstallPlanError::UnsafeCommand(_)),
                "ambiguous path was not rejected: {error}"
            );
            assert!(
                !error.to_string().is_empty(),
                "rejection must carry a diagnostic"
            );
        }
    }

    fn ipc_loopback_pair() -> (std::net::TcpStream, std::net::TcpStream) {
        let listener = std::net::TcpListener::bind((std::net::Ipv4Addr::LOCALHOST, 0)).unwrap();
        let address = listener.local_addr().unwrap();
        let client = std::net::TcpStream::connect(address).unwrap();
        let (server, _) = listener.accept().unwrap();
        (client, server)
    }

    #[test]
    fn ipc_framing_enforces_bounds_truncation_and_deadlines() {
        use std::io::{BufReader, Write as _};
        use std::time::{Duration, Instant};

        let (client, mut server) = ipc_loopback_pair();
        let mut reader = BufReader::new(client.try_clone().unwrap());
        let handle = std::thread::spawn(move || {
            server.write_all(b"hello\r\n").unwrap();
        });
        assert_eq!(
            read_bounded_ipc_line(&mut reader, 16, Instant::now() + Duration::from_secs(2))
                .unwrap()
                .as_deref(),
            Some("hello")
        );
        handle.join().unwrap();

        let (client, mut server) = ipc_loopback_pair();
        let mut reader = BufReader::new(client.try_clone().unwrap());
        let handle = std::thread::spawn(move || {
            let _ = server.write_all(&[b'x'; 17]);
        });
        assert!(matches!(
            read_bounded_ipc_line(&mut reader, 16, Instant::now() + Duration::from_secs(2)),
            Err(ElevatedIpcFrameError::Oversized(16))
        ));
        handle.join().unwrap();

        let (client, mut server) = ipc_loopback_pair();
        let mut reader = BufReader::new(client.try_clone().unwrap());
        let handle = std::thread::spawn(move || {
            server.write_all(b"partial").unwrap();
            let _ = server.shutdown(std::net::Shutdown::Write);
        });
        assert!(matches!(
            read_bounded_ipc_line(&mut reader, 16, Instant::now() + Duration::from_secs(2)),
            Err(ElevatedIpcFrameError::Truncated)
        ));
        handle.join().unwrap();

        let (client, mut server) = ipc_loopback_pair();
        let mut reader = BufReader::new(client.try_clone().unwrap());
        let handle = std::thread::spawn(move || {
            let _ = server.write_all(b"x");
            std::thread::sleep(Duration::from_millis(500));
        });
        let started = Instant::now();
        assert!(matches!(
            read_bounded_ipc_line(&mut reader, 16, Instant::now() + Duration::from_millis(120)),
            Err(ElevatedIpcFrameError::DeadlineExceeded)
        ));
        assert!(
            started.elapsed() < Duration::from_millis(450),
            "whole-message deadline was not enforced: {:?}",
            started.elapsed()
        );
        handle.join().unwrap();

        let (mut client, _server) = ipc_loopback_pair();
        assert!(matches!(
            write_bounded_ipc_line(
                &mut client,
                &"x".repeat(17),
                16,
                Instant::now() + Duration::from_secs(1)
            ),
            Err(ElevatedIpcFrameError::Oversized(16))
        ));
    }

    fn ipc_fixture_request() -> wcleaner_core::PrivilegedRequest {
        let plan = wcleaner_core::OperationPlan {
            id: "ipc-fixture".into(),
            module: wcleaner_core::Module::JunkFiles,
            account_scope: AccountScope::Machine,
            scan_intensity: None,
            targets: vec![],
            requested_by_sid: "S-1-5-21-fixture".into(),
            created_epoch_seconds: 1,
        };
        let approval = wcleaner_core::Approval {
            operation_id: plan.id.clone(),
            plan_fingerprint: plan.fingerprint(),
            account_scope: plan.account_scope.clone(),
            granted_by_sid: plan.requested_by_sid.clone(),
            expires_epoch_seconds: 100,
        };
        wcleaner_core::PrivilegedRequest {
            plan,
            approval,
            operation: wcleaner_core::PrivilegedOperation::CreateRestorePoint {
                operation_id: "ipc-fixture".into(),
            },
            executing_user_sid: "S-1-5-21-fixture".into(),
            now_epoch_seconds: 1,
        }
    }

    fn ipc_fixture_session(
        client: std::net::TcpStream,
        response_timeout: std::time::Duration,
    ) -> ElevatedIpcSession {
        let reader = std::io::BufReader::new(client.try_clone().unwrap());
        ElevatedIpcSession {
            reader,
            writer: client,
            secret_path: std::env::temp_dir()
                .join(format!("wcleaner-ipc-test-{}.secret", std::process::id())),
            operation_id: "ipc-fixture".into(),
            worker: ElevatedWorkerLaunch {
                process_handle: std::ptr::null_mut(),
            },
            response_timeout_override: Some(response_timeout),
            plan_bound: false,
            closed: false,
        }
    }

    #[test]
    fn elevated_ipc_client_bounds_responses_and_treats_disconnects_as_unknown() {
        use std::io::{BufReader, Write as _};
        use std::time::{Duration, Instant};

        let (client, mut server) = ipc_loopback_pair();
        let handle = std::thread::spawn(move || {
            let mut reader = BufReader::new(server.try_clone().unwrap());
            let line = read_bounded_ipc_line(
                &mut reader,
                IPC_MAX_FRAME_BYTES,
                Instant::now() + Duration::from_secs(5),
            )
            .unwrap()
            .unwrap();
            assert!(line.contains("ipc-fixture"));
            write_bounded_ipc_line(
                &mut server,
                r#"{"status":"completed"}"#,
                IPC_MAX_FRAME_BYTES,
                Instant::now() + Duration::from_secs(5),
            )
            .unwrap();
        });
        let mut session = ipc_fixture_session(client, Duration::from_secs(5));
        let response = session.send_request(&ipc_fixture_request()).unwrap();
        assert_eq!(response["status"], "completed");
        handle.join().unwrap();

        for behavior in ["disconnect", "truncated", "malformed"] {
            let (client, mut server) = ipc_loopback_pair();
            let handle = std::thread::spawn(move || {
                let mut reader = BufReader::new(server.try_clone().unwrap());
                let _ = read_bounded_ipc_line(
                    &mut reader,
                    IPC_MAX_FRAME_BYTES,
                    Instant::now() + Duration::from_secs(5),
                );
                match behavior {
                    "disconnect" => {}
                    "truncated" => {
                        let _ = server.write_all(br#"{"status":"#);
                        let _ = server.shutdown(std::net::Shutdown::Write);
                    }
                    "malformed" => {
                        let _ = server.write_all(b"not-json\n");
                    }
                    _ => unreachable!(),
                }
            });
            let mut session = ipc_fixture_session(client, Duration::from_secs(5));
            let error = session.send_request(&ipc_fixture_request()).unwrap_err();
            assert!(
                matches!(error, ElevatedIpcError::UnknownOutcome(_)),
                "{behavior}: unexpected error {error:?}"
            );
            handle.join().unwrap();
        }

        let (client, server) = ipc_loopback_pair();
        let handle = std::thread::spawn(move || {
            let mut reader = BufReader::new(server.try_clone().unwrap());
            let _ = read_bounded_ipc_line(
                &mut reader,
                IPC_MAX_FRAME_BYTES,
                Instant::now() + Duration::from_secs(5),
            );
            std::thread::sleep(Duration::from_millis(400));
        });
        let mut session = ipc_fixture_session(client, Duration::from_millis(120));
        let started = Instant::now();
        let error = session.send_request(&ipc_fixture_request()).unwrap_err();
        assert!(matches!(error, ElevatedIpcError::UnknownOutcome(_)));
        assert!(started.elapsed() < Duration::from_millis(350));
        handle.join().unwrap();
    }

    #[test]
    fn elevated_ipc_client_never_reads_a_late_reply_as_the_next_answer() {
        use std::io::BufReader;
        use std::time::{Duration, Instant};

        let (client, mut server) = ipc_loopback_pair();
        let handle = std::thread::spawn(move || {
            let mut reader = BufReader::new(server.try_clone().unwrap());
            let deadline = Instant::now() + Duration::from_secs(5);
            read_bounded_ipc_line(&mut reader, IPC_MAX_FRAME_BYTES, deadline)
                .unwrap()
                .unwrap();
            std::thread::sleep(Duration::from_millis(300));
            let _ = write_bounded_ipc_line(
                &mut server,
                r#"{"status":"completed","result":"late"}"#,
                IPC_MAX_FRAME_BYTES,
                deadline,
            );
            // No second request may reach the worker on this session.
            read_bounded_ipc_line(&mut reader, IPC_MAX_FRAME_BYTES, deadline)
        });
        let mut session = ipc_fixture_session(client, Duration::from_millis(100));
        let error = session.send_request(&ipc_fixture_request()).unwrap_err();
        assert!(matches!(error, ElevatedIpcError::UnknownOutcome(_)));
        std::thread::sleep(Duration::from_millis(400));
        let error = session.send_request(&ipc_fixture_request()).unwrap_err();
        assert!(matches!(error, ElevatedIpcError::SessionClosed), "{error}");
        assert!(!matches!(handle.join().unwrap(), Ok(Some(_))));
    }

    #[test]
    fn unbounded_worker_operations_outlast_the_default_response_limit() {
        let wipe = wcleaner_core::PrivilegedOperation::WipeFreeSpace {
            operation_id: "ipc-fixture".into(),
            drive: "X:".into(),
            passes: 1,
            max_fill_bytes: None,
            min_free_bytes: 1,
            allow_removable: false,
        };
        assert_eq!(
            ipc_response_timeout(&wipe),
            IPC_LONG_RUNNING_RESPONSE_TIMEOUT
        );
        // The worker stops vendor uninstallers itself after 30 minutes.
        let vendor = wcleaner_core::PrivilegedOperation::RunVendorUninstaller {
            operation_id: "ipc-fixture".into(),
            stable_id: "fixture".into(),
            prefer_quiet: false,
        };
        assert_eq!(ipc_response_timeout(&vendor), IPC_RESPONSE_TIMEOUT);
    }
}

#[cfg(windows)]
pub fn resolve_shortcut_target(link_path: &std::path::Path) -> Result<String, String> {
    use windows::Win32::System::Com::{
        CLSCTX_INPROC_SERVER, COINIT_APARTMENTTHREADED, CoCreateInstance, CoInitializeEx,
        CoUninitialize, IPersistFile,
    };
    use windows::Win32::UI::Shell::{IShellLinkW, ShellLink};
    use windows::core::Interface;

    unsafe {
        CoInitializeEx(None, COINIT_APARTMENTTHREADED)
            .ok()
            .map_err(|error| format!("COM init failed: {error}"))?;
        let result = (|| {
            let shell_link: IShellLinkW = CoCreateInstance(&ShellLink, None, CLSCTX_INPROC_SERVER)
                .map_err(|error| format!("ShellLink creation failed: {error}"))?;
            let persist: IPersistFile = shell_link
                .cast()
                .map_err(|error| format!("shortcut persistence access failed: {error}"))?;
            persist
                .Load(
                    &windows::core::HSTRING::from(link_path.as_os_str()),
                    windows::Win32::System::Com::STGM_READ,
                )
                .map_err(|error| format!("shortcut load failed: {error}"))?;
            let mut buffer = vec![0u16; 1024];
            let path_string = shell_link
                .GetPath(
                    &mut buffer,
                    std::ptr::null_mut(),
                    windows::Win32::UI::Shell::SLGP_RAWPATH.0 as u32,
                )
                .map(|_| {
                    let end = buffer
                        .iter()
                        .position(|unit| *unit == 0)
                        .unwrap_or(buffer.len());
                    String::from_utf16_lossy(&buffer[..end])
                })
                .map_err(|error| format!("shortcut target read failed: {error}"))?;
            Ok::<String, String>(path_string)
        })();
        CoUninitialize();
        result
    }
}

#[cfg(not(windows))]
pub fn resolve_shortcut_target(_link_path: &std::path::Path) -> Result<String, String> {
    Err("shortcut resolution is Windows-only".into())
}
