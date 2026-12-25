//! Read-only search for what an uninstalled program left behind.
//!
//! Only exact names count, directly in the places where programs keep their
//! data or inside the folder or key of their vendor. The rules are in
//! [`wcleaner_core::leftovers`], and the helper checks them again.
use std::path::{Path, PathBuf};
use wcleaner_core::{
    AccountScope, Confidence, EvidenceKind, InstallEntry, OwnershipEvidence, RegistryView,
    leftovers::{
        fold_name, leaf_name, may_hold_program_files, may_hold_program_settings,
        names_below_vendor, program_folders, program_ids, program_names, used_by, vendor_names,
    },
    normalize_path,
};
use wcleaner_scanner::{FileScanRoot, RegistryProvider, RegistryScanRoot};

#[derive(Debug, Default)]
pub struct UninstalledLeftovers {
    pub files: Vec<FileScanRoot>,
    pub registry: Vec<RegistryScanRoot>,
    pub notices: Vec<String>,
}

impl UninstalledLeftovers {
    /// The exact folders, shortcuts and keys that bound a removal.
    pub fn roots(&self) -> Vec<String> {
        self.files
            .iter()
            .map(|root| root.path.to_string_lossy().into_owned())
            .chain(self.registry.iter().map(|root| root.key_path.clone()))
            .collect()
    }
}

fn proof(kind: EvidenceKind, confidence: Confidence, detail: String) -> Vec<OwnershipEvidence> {
    vec![OwnershipEvidence {
        kind,
        detail,
        confidence,
    }]
}

fn plain_folder(path: &Path) -> bool {
    std::fs::symlink_metadata(path)
        .is_ok_and(|data| data.is_dir() && !crate::search_location_is_reparse_point(&data))
}

/// Per-user programs also live in `Local\Programs`, and some keep data in
/// `LocalLow`, next to the usual profile folders.
fn with_program_locations(locations: &[PathBuf]) -> Vec<PathBuf> {
    let mut all = Vec::new();
    for location in locations {
        crate::push_unique_path(&mut all, location.clone());
        if normalize_path(&location.to_string_lossy()).ends_with(r"\appdata\local") {
            for extra in [
                location.join("Programs"),
                location.with_file_name("LocalLow"),
            ] {
                if plain_folder(&extra) {
                    crate::push_unique_path(&mut all, extra);
                }
            }
        }
    }
    for variable in ["ProgramFiles", "ProgramFiles(x86)"] {
        if let Some(folder) = std::env::var_os(variable) {
            crate::push_unique_path(&mut all, folder.into());
        }
    }
    all
}

pub fn leftovers_after_uninstall(
    entry: &InstallEntry,
    installed: &[InstallEntry],
    locations: &[PathBuf],
    provider: &dyn RegistryProvider,
) -> UninstalledLeftovers {
    find(
        entry,
        installed,
        locations,
        provider,
        may_hold_program_files,
    )
}

fn find(
    entry: &InstallEntry,
    installed: &[InstallEntry],
    locations: &[PathBuf],
    provider: &dyn RegistryProvider,
    may_hold_files: fn(&str) -> bool,
) -> UninstalledLeftovers {
    let mut found = UninstalledLeftovers::default();
    let names = program_names(entry);
    let below_vendor = names_below_vendor(entry);
    let vendors = vendor_names(entry);

    let mut paths: Vec<(PathBuf, Vec<OwnershipEvidence>)> = Vec::new();
    for folder in program_folders(entry) {
        let path = PathBuf::from(&folder);
        // A folder that doesn't carry the program's name may hold anything.
        if names.contains(&leaf_name(&folder)) && plain_folder(&path) {
            paths.push((
                path,
                proof(
                    EvidenceKind::InstallPath,
                    Confidence::High,
                    format!("install folder of {}", entry.display_name),
                ),
            ));
        }
    }
    for location in with_program_locations(locations) {
        if !plain_folder(&location) {
            continue;
        }
        let children = match std::fs::read_dir(&location) {
            Ok(children) => children,
            Err(error) => {
                found
                    .notices
                    .push(format!("{} unreadable: {error}", location.display()));
                continue;
            }
        };
        for child in children.flatten() {
            let path = child.path();
            let name = leaf_name(&path.to_string_lossy());
            let shortcut = path
                .extension()
                .is_some_and(|extension| extension.eq_ignore_ascii_case("lnk"));
            if names.contains(&name) && (shortcut || plain_folder(&path)) {
                paths.push((path, named(entry)));
            } else if vendors.contains(&name) && plain_folder(&path) {
                for inner in std::fs::read_dir(&path).into_iter().flatten().flatten() {
                    let path = inner.path();
                    if below_vendor.contains(&leaf_name(&path.to_string_lossy()))
                        && plain_folder(&path)
                    {
                        paths.push((path, named(entry)));
                    }
                }
            }
        }
    }
    let mut seen = Vec::new();
    for (path, evidence) in paths {
        let text = path.to_string_lossy().into_owned();
        let normalized = normalize_path(&text);
        if seen.contains(&normalized) || !may_hold_files(&text) {
            continue;
        }
        seen.push(normalized);
        let used = used_by(&text, installed);
        if let Some(other) = used {
            found.notices.push(in_use(&text, other));
        }
        found.files.push(FileScanRoot {
            path,
            evidence,
            similar_name_only: false,
            shared_dependency: used.is_some(),
        });
    }

    let ids = program_ids(entry);
    let mut keys: Vec<(String, RegistryView, Vec<OwnershipEvidence>)> = Vec::new();
    for (hive, view) in [
        ("HKCU", RegistryView::X64),
        ("HKLM", RegistryView::X64),
        ("HKLM", RegistryView::X86),
    ] {
        let software = format!(r"{hive}\Software");
        for child in provider.subkeys(&view, &software).unwrap_or_default() {
            let key = format!(r"{software}\{child}");
            let name = fold_name(&child);
            if ids.contains(&fold_name(child.trim_matches(['{', '}']))) {
                keys.push((
                    key,
                    view.clone(),
                    proof(
                        EvidenceKind::ProductId,
                        Confidence::High,
                        format!("product ID of {}", entry.display_name),
                    ),
                ));
            } else if names.contains(&name) {
                keys.push((key, view.clone(), named(entry)));
            } else if vendors.contains(&name) {
                for inner in provider.subkeys(&view, &key).unwrap_or_default() {
                    if below_vendor.contains(&fold_name(&inner)) {
                        keys.push((format!(r"{key}\{inner}"), view.clone(), named(entry)));
                    }
                }
            }
        }
        // The program's own file type and link type, such as ".fixture".
        let classes = format!(r"{software}\Classes");
        for child in provider.subkeys(&view, &classes).unwrap_or_default() {
            if names.contains(&fold_name(child.strip_prefix('.').unwrap_or(&child))) {
                keys.push((format!(r"{classes}\{child}"), view.clone(), named(entry)));
            }
        }
    }
    for (key_path, view, evidence) in keys {
        if !may_hold_program_settings(&key_path) {
            continue;
        }
        if let Some(other) = used_by(&key_path, installed) {
            found.notices.push(in_use(&key_path, other));
            continue;
        }
        found.registry.push(RegistryScanRoot {
            key_path,
            view,
            evidence,
            shared_key: false,
            match_terms: vec![],
        });
    }
    // Startup values are shared with other programs and stay review-only.
    found.registry.extend(
        crate::registry_scan_roots_for_install(entry)
            .into_iter()
            .filter(|root| root.shared_key),
    );
    found
}

fn named(entry: &InstallEntry) -> Vec<OwnershipEvidence> {
    proof(
        EvidenceKind::DisplayName,
        Confidence::Medium,
        format!("exact name of {}, which is uninstalled", entry.display_name),
    )
}

fn in_use(place: &str, other: &InstallEntry) -> String {
    format!("{place} stays, because {} may use it", other.display_name)
}

/// Where to look for a program that is gone. Its data is in the profile even
/// when it was installed for the whole computer.
pub fn uninstalled_search_locations(scope: &AccountScope) -> crate::ProfileSearchLocationReport {
    if *scope == AccountScope::AllUsers {
        crate::all_user_profile_search_locations()
    } else {
        crate::ProfileSearchLocationReport {
            locations: crate::default_profile_search_locations(),
            skipped: vec![],
        }
    }
}

/// After a reviewed key is gone, remove the keys above it that hold nothing,
/// up to the program's own key. Windows refuses a key that still has subkeys.
/// Restoring the reviewed key creates them again. A key that is an item of the
/// same `approved` plan waits for its own turn, backup and journal entry.
pub fn delete_empty_registry_parents(
    source: &wcleaner_core::ReviewedSource,
    root: &str,
    approved: &[wcleaner_core::CleanupTarget],
) {
    let wcleaner_core::ReviewedSource::RegistryKey { path, view, .. } = source else {
        return;
    };
    if !may_hold_program_settings(root) {
        return;
    }
    let root = normalize_path(root);
    let mut key = normalize_path(path);
    let planned = |parent: &str| {
        approved.iter().any(|target| {
            matches!(
                target,
                wcleaner_core::CleanupTarget::ReviewedLeftover {
                    source: wcleaner_core::ReviewedSource::RegistryKey {
                        path,
                        view: planned_view,
                        ..
                    },
                    ..
                } if planned_view == view && normalize_path(path) == parent
            )
        })
    };
    while let Some((parent, _)) = key.rsplit_once('\\') {
        if planned(parent)
            || !wcleaner_core::path_is_within_normalized(parent, &root)
            || !crate::delete_registry_key_if_empty(view, parent).unwrap_or(false)
        {
            break;
        }
        key = parent.to_owned();
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::collections::BTreeMap;
    use wcleaner_core::InstallKind;

    #[derive(Default)]
    struct Keys(BTreeMap<&'static str, Vec<&'static str>>);
    impl RegistryProvider for Keys {
        fn subkeys(&self, _: &RegistryView, key: &str) -> Result<Vec<String>, String> {
            Ok(self
                .0
                .get(key)
                .into_iter()
                .flatten()
                .map(|name| name.to_string())
                .collect())
        }
        fn values(&self, _: &RegistryView, _: &str) -> Result<Vec<(String, String)>, String> {
            Ok(vec![])
        }
    }

    fn entry(name: &str, version: &str, publisher: &str) -> InstallEntry {
        InstallEntry {
            stable_id: name.into(),
            display_name: name.into(),
            version: Some(version.into()),
            publisher: Some(publisher.into()),
            install_location: None,
            uninstall_command: None,
            quiet_uninstall_command: None,
            registry_key: Some(
                r"HKCU\Software\Microsoft\Windows\CurrentVersion\Uninstall\11111111-2222-5333-8444-555555555555"
                    .into(),
            ),
            product_id: None,
            owner_sid: None,
            registry_view: Some(RegistryView::X64),
            account_scope: AccountScope::CurrentUser,
            kind: InstallKind::Exe,
            size_bytes: None,
            system_component: false,
            hidden: false,
        }
    }

    #[test]
    fn a_versioned_name_finds_its_folders_and_keys_but_not_its_neighbours() {
        let temp = tempfile::tempdir().unwrap();
        let local = temp
            .path()
            .join(r"Users")
            .join("me")
            .join("AppData")
            .join("Local");
        for folder in [
            "Glimmer",
            "glimmer-updater",
            "GlimmerTools",
            "Glimmer 2",
            "Other",
            "Programs/glimmer",
            "Northwind/Glimmer",
            "Northwind/Atlas",
        ] {
            std::fs::create_dir_all(local.join(folder)).unwrap();
        }
        let keys = Keys(BTreeMap::from([
            (
                r"HKCU\Software",
                vec![
                    "Glimmer",
                    "GlimmerTools",
                    "Northwind",
                    "{11111111-2222-5333-8444-555555555555}",
                    "Microsoft",
                ],
            ),
            (r"HKCU\Software\Northwind", vec!["Glimmer", "Atlas"]),
            (r"HKCU\Software\Classes", vec![".glimmer", ".glim", ".txt"]),
        ]));
        let gone = entry("Glimmer 1.0.3", "1.0.3", "Northwind, Inc.");
        // The test folder is below Temp, which the real rule refuses.
        let allowed: fn(&str) -> bool = |_| true;
        let found = find(&gone, &[], std::slice::from_ref(&local), &keys, allowed);
        let mut folders: Vec<_> = found
            .files
            .iter()
            .filter_map(|root| root.path.strip_prefix(&local).ok())
            .map(|path| path.to_string_lossy().replace('\\', "/"))
            .collect();
        folders.sort();
        assert_eq!(
            folders,
            [
                "Glimmer",
                "Northwind/Glimmer",
                "Programs/glimmer",
                "glimmer-updater"
            ]
        );
        let own: Vec<_> = found
            .registry
            .iter()
            .filter(|root| !root.shared_key)
            .map(|root| root.key_path.as_str())
            .collect();
        assert_eq!(
            own,
            [
                r"HKCU\Software\Glimmer",
                r"HKCU\Software\Northwind\Glimmer",
                r"HKCU\Software\{11111111-2222-5333-8444-555555555555}",
                r"HKCU\Software\Classes\.glimmer",
            ]
        );
        // The uninstall key is gone, so it is not reported as unreadable.
        assert!(found.notices.is_empty(), "{:?}", found.notices);
        assert!(!found.roots().iter().any(|root| root.contains("Uninstall")));

        // Another version is still installed, so nothing can be selected.
        let newer = entry("Glimmer 2.0.0", "2.0.0", "Northwind, Inc.");
        let found = find(&gone, &[newer], &[local], &keys, allowed);
        assert!(found.files.iter().all(|root| root.shared_dependency));
        assert!(found.registry.iter().all(|root| root.shared_key));
        assert!(found.notices[0].contains("Glimmer 2.0.0 may use it"));
    }
}
