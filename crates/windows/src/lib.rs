use std::os::windows::ffi::OsStrExt;

use thiserror::Error;
use wcleaner_core::{
    AccountScope, Confidence, EvidenceKind, InstallEntry, InstallKind, OwnershipEvidence,
    RegistryView, stable_hex_digest,
};
use wcleaner_scanner::{FileScanRoot, RegistryScanRoot};
use windows::Win32::Foundation::{
    CloseHandle, ERROR_MORE_DATA, ERROR_NO_MORE_ITEMS, ERROR_SUCCESS, HLOCAL, LocalFree,
};
use windows::Win32::Security::Authorization::ConvertSidToStringSidW;
use windows::Win32::Security::{GetTokenInformation, TOKEN_QUERY, TOKEN_USER, TokenUser};
use windows::Win32::System::ApplicationInstallationAndServicing::{
    INSTALLPROPERTY_INSTALLLOCATION, INSTALLPROPERTY_PRODUCTNAME, INSTALLPROPERTY_PUBLISHER,
    INSTALLPROPERTY_VERSIONSTRING, MSIINSTALLCONTEXT, MSIINSTALLCONTEXT_MACHINE,
    MSIINSTALLCONTEXT_USERMANAGED, MSIINSTALLCONTEXT_USERUNMANAGED, MsiEnumProductsExW,
    MsiGetProductInfoExW,
};
use windows::Win32::System::Threading::{GetCurrentProcess, OpenProcessToken};
use windows::core::{PCWSTR, PWSTR, w};
use windows_registry::{CURRENT_USER, Key, LOCAL_MACHINE};

const UNINSTALL_KEY: &str = r"Software\Microsoft\Windows\CurrentVersion\Uninstall";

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

pub fn default_profile_search_locations() -> Vec<std::path::PathBuf> {
    ["APPDATA", "LOCALAPPDATA", "PROGRAMDATA"]
        .iter()
        .filter_map(std::env::var_os)
        .map(std::path::PathBuf::from)
        .collect()
}

pub fn file_scan_roots_for_install(entry: &InstallEntry) -> Vec<FileScanRoot> {
    file_scan_roots_for_install_in_locations(entry, &default_profile_search_locations())
}

pub fn file_scan_roots_for_install_in_locations(
    entry: &InstallEntry,
    search_locations: &[std::path::PathBuf],
) -> Vec<FileScanRoot> {
    let mut roots = Vec::new();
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
        let Ok(children) = std::fs::read_dir(location) else {
            continue;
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
    roots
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
    roots.sort_by_key(|root| root.key_path.to_lowercase());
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

pub fn discover_desktop_installs() -> Result<Vec<InstallEntry>, WindowsAdapterError> {
    let mut entries = Vec::new();
    let current_user_sid = current_user_sid();
    for root in [RegistryRoot::CurrentUser, RegistryRoot::LocalMachine] {
        for view in [RegistryView::X64, RegistryView::X86] {
            if let Err(error) =
                scan_uninstall_view(root, &view, current_user_sid.as_deref(), &mut entries)
            {
                tracing::debug!(?error, ?root, ?view, "uninstall registry view unavailable");
            }
        }
    }
    scan_msi_products(&mut entries);
    dedupe_entries(&mut entries);
    entries.sort_by(|left, right| {
        left.display_name
            .to_lowercase()
            .cmp(&right.display_name.to_lowercase())
            .then_with(|| left.version.cmp(&right.version))
    });
    Ok(entries)
}

#[derive(Clone, Copy, Debug)]
enum RegistryRoot {
    CurrentUser,
    LocalMachine,
}

fn scan_uninstall_view(
    root: RegistryRoot,
    view: &RegistryView,
    current_user_sid: Option<&str>,
    entries: &mut Vec<InstallEntry>,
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
    let uninstall = options.open(UNINSTALL_KEY)?;
    for child_name in uninstall.keys()? {
        let child = match uninstall.open(&child_name) {
            Ok(child) => child,
            Err(error) => {
                tracing::debug!(?error, child_name, "skipping unreadable uninstall key");
                continue;
            }
        };
        if let Some(entry) = read_entry(root, view.clone(), current_user_sid, &child_name, &child) {
            entries.push(entry);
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
) -> Option<InstallEntry> {
    let display_name = key.get_string("DisplayName").ok()?.trim().to_string();
    if display_name.is_empty() {
        return None;
    }
    let system_component = key.get_u32("SystemComponent").ok() == Some(1);
    let hidden = system_component;
    let scope = match root {
        RegistryRoot::CurrentUser => AccountScope::CurrentUser,
        RegistryRoot::LocalMachine => AccountScope::Machine,
    };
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
    let install_location = optional_string(key, "InstallLocation");
    let uninstall_command = optional_string(key, "UninstallString");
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
    let owner_sid = match root {
        RegistryRoot::CurrentUser => current_user_sid.map(str::to_string),
        RegistryRoot::LocalMachine => None,
    };
    let stable_id = stable_install_id(
        product_id.as_deref(),
        owner_sid.as_deref(),
        &scope,
        &format!("{}|{}|{:?}", registry_path, display_name, view),
    );
    Some(InstallEntry {
        stable_id,
        display_name,
        version: optional_string(key, "DisplayVersion"),
        publisher: optional_string(key, "Publisher"),
        install_location,
        uninstall_command,
        quiet_uninstall_command: optional_string(key, "QuietUninstallString"),
        registry_key: Some(registry_path),
        product_id,
        owner_sid,
        registry_view: Some(view),
        account_scope: scope,
        kind,
        size_bytes: key
            .get_u32("EstimatedSize")
            .ok()
            .map(|kb| u64::from(kb) * 1024),
        system_component,
        hidden,
    })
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

fn scan_msi_products(entries: &mut Vec<InstallEntry>) {
    scan_msi_context(MSIINSTALLCONTEXT_MACHINE, None, entries);
    let all_users = w!("s-1-1-0");
    let mut scanned_user_context = false;
    for context in [
        MSIINSTALLCONTEXT_USERMANAGED,
        MSIINSTALLCONTEXT_USERUNMANAGED,
    ] {
        scanned_user_context |= scan_msi_context(context, Some(all_users), entries);
    }
    if !scanned_user_context {
        for context in [
            MSIINSTALLCONTEXT_USERMANAGED,
            MSIINSTALLCONTEXT_USERUNMANAGED,
        ] {
            scan_msi_context(context, None, entries);
        }
    }
}

fn scan_msi_context(
    context: MSIINSTALLCONTEXT,
    user_sid: Option<PCWSTR>,
    entries: &mut Vec<InstallEntry>,
) -> bool {
    let mut found = false;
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
            break;
        }
        found = true;
        if let Some(entry) = read_msi_entry(&product, installed_context, &sid_buffer) {
            entries.push(entry);
        }
    }
    found
}

fn read_msi_entry(
    product: &[u16; 39],
    context: MSIINSTALLCONTEXT,
    sid_buffer: &[u16; 256],
) -> Option<InstallEntry> {
    let product_id = wide_string(product)?;
    let owner_sid = wide_string(sid_buffer).filter(|sid| sid != "s-1-1-0");
    let owner_wide = owner_sid.as_deref().map(wide_null);
    let owner_pcwstr = owner_wide
        .as_ref()
        .map_or(PCWSTR::null(), |value| PCWSTR(value.as_ptr()));
    let display_name = msi_property(product, owner_pcwstr, context, INSTALLPROPERTY_PRODUCTNAME)?;
    if display_name.trim().is_empty() {
        return None;
    }
    let scope = if context == MSIINSTALLCONTEXT_MACHINE {
        AccountScope::Machine
    } else {
        AccountScope::CurrentUser
    };
    let version = msi_property(
        product,
        owner_pcwstr,
        context,
        INSTALLPROPERTY_VERSIONSTRING,
    );
    let publisher = msi_property(product, owner_pcwstr, context, INSTALLPROPERTY_PUBLISHER);
    let install_location = msi_property(
        product,
        owner_pcwstr,
        context,
        INSTALLPROPERTY_INSTALLLOCATION,
    );
    let stable_id = stable_install_id(
        Some(&product_id),
        owner_sid.as_deref(),
        &scope,
        &format!("msi|{}|{}", product_id, display_name),
    );
    Some(InstallEntry {
        stable_id,
        display_name: display_name.trim().to_string(),
        version,
        publisher,
        install_location,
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

fn msi_property(
    product: &[u16; 39],
    owner_sid: PCWSTR,
    context: MSIINSTALLCONTEXT,
    property: PCWSTR,
) -> Option<String> {
    let mut len = 0u32;
    let product_ptr = PCWSTR(product.as_ptr());
    let first = unsafe {
        // SAFETY: `product` is a fixed 39-character product buffer returned by
        // MSI and remains valid for the call. No output buffer is passed; MSI
        // only writes the required length through `len`.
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

fn current_user_sid() -> Option<String> {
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

fn optional_string(key: &Key, name: &str) -> Option<String> {
    key.get_string(name)
        .ok()
        .map(|value| value.trim().to_string())
        .filter(|value| !value.is_empty())
}

fn dedupe_entries(entries: &mut Vec<InstallEntry>) {
    let mut unique = Vec::<InstallEntry>::new();
    for entry in entries.drain(..) {
        if let Some(index) = unique
            .iter()
            .position(|existing| same_install_record(existing, &entry))
        {
            merge_install_record(&mut unique[index], entry);
        } else {
            unique.push(entry);
        }
    }
    *entries = unique;
}

fn same_install_record(left: &InstallEntry, right: &InstallEntry) -> bool {
    let same_product = match (&left.product_id, &right.product_id) {
        (Some(left), Some(right)) => left.eq_ignore_ascii_case(right),
        _ => false,
    };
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

pub struct WindowsRegistryProvider;

impl wcleaner_scanner::RegistryProvider for WindowsRegistryProvider {
    fn subkeys(&self, view: &RegistryView, key_path: &str) -> Result<Vec<String>, String> {
        let key = open_registry_path(view, key_path)?;
        key.keys()
            .map(|keys| keys.collect())
            .map_err(|error| error.to_string())
    }

    fn values(&self, view: &RegistryView, key_path: &str) -> Result<Vec<(String, String)>, String> {
        let key = open_registry_path(view, key_path)?;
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
}

fn open_registry_path(view: &RegistryView, key_path: &str) -> Result<Key, String> {
    let normalized = key_path.replace('/', "\\").to_ascii_lowercase();
    let (root, relative) = if let Some(relative) = normalized.strip_prefix("hklm\\") {
        (LOCAL_MACHINE, relative)
    } else if let Some(relative) = normalized.strip_prefix("hkcu\\") {
        (CURRENT_USER, relative)
    } else {
        return Err("registry path must start with HKLM or HKCU".into());
    };
    let mut options = root.options();
    options.read();
    match view {
        RegistryView::X64 => options.wow64_64(),
        RegistryView::X86 => options.wow64_32(),
    };
    options.open(relative).map_err(|error| error.to_string())
}

#[cfg(test)]
mod tests {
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
        let roots = file_scan_roots_for_install_in_locations(&entry, &[temp.path().to_path_buf()]);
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
