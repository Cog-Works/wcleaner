use thiserror::Error;
use wcleaner_core::{AccountScope, InstallEntry, InstallKind, RegistryView, stable_hex_digest};
use windows_registry::{CURRENT_USER, Key, LOCAL_MACHINE};

const UNINSTALL_KEY: &str = r"Software\Microsoft\Windows\CurrentVersion\Uninstall";

#[derive(Debug, Error)]
pub enum WindowsAdapterError {
    #[error(transparent)]
    Registry(#[from] windows_result::Error),
}

pub fn discover_desktop_installs() -> Result<Vec<InstallEntry>, WindowsAdapterError> {
    let mut entries = Vec::new();
    for root in [RegistryRoot::CurrentUser, RegistryRoot::LocalMachine] {
        for view in [RegistryView::X64, RegistryView::X86] {
            if let Err(error) = scan_uninstall_view(root, &view, &mut entries) {
                tracing::debug!(?error, ?root, ?view, "uninstall registry view unavailable");
            }
        }
    }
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
        if let Some(entry) = read_entry(root, view.clone(), &child_name, &child) {
            entries.push(entry);
        }
    }
    Ok(())
}

fn read_entry(
    root: RegistryRoot,
    view: RegistryView,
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
    let stable_id = stable_hex_digest(
        format!(
            "{}|{}|{:?}|{}",
            registry_path,
            display_name,
            view,
            product_id.as_deref().unwrap_or("")
        )
        .as_bytes(),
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

fn optional_string(key: &Key, name: &str) -> Option<String> {
    key.get_string(name)
        .ok()
        .map(|value| value.trim().to_string())
        .filter(|value| !value.is_empty())
}

fn dedupe_entries(entries: &mut Vec<InstallEntry>) {
    let mut unique = Vec::<InstallEntry>::new();
    for entry in entries.drain(..) {
        let duplicate = unique.iter().any(|existing| {
            existing
                .display_name
                .eq_ignore_ascii_case(&entry.display_name)
                && existing.version == entry.version
                && existing.product_id == entry.product_id
                && existing.account_scope == entry.account_scope
                && existing.install_location == entry.install_location
        });
        if !duplicate {
            unique.push(entry);
        }
    }
    *entries = unique;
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
}
