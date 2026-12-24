//! What a program may have left behind after its uninstaller removed its own
//! registration.
//!
//! The registration can no longer prove who owns a file. A leftover is only
//! removable below one exact folder or key that carries the name of the removed
//! program, inside a place where programs keep their data, and only while no
//! installed program uses that place.
use crate::{
    CleanupTarget, InstallEntry, PathDisposition, ReviewedSource, evaluate_path,
    install_entry_identity_hash, normalize_path,
};

/// Names that many programs share, or that belong to Windows or to WCleaner.
const SHARED_NAMES: &[&str] = &[
    "app",
    "application",
    "applications",
    "apps",
    "bin",
    "cache",
    "classes",
    "client",
    "clients",
    "common",
    "commonfiles",
    "crashdumps",
    "data",
    "desktop",
    "documents",
    "installer",
    "internetexplorer",
    "launcher",
    "local",
    "microsoft",
    "modifiablewindowsapps",
    "odbc",
    "packagecache",
    "packages",
    "policies",
    "programs",
    "registeredapplications",
    "roaming",
    "setup",
    "shared",
    "temp",
    "tools",
    "uninstall",
    "uninstaller",
    "update",
    "updater",
    "user",
    "users",
    "wcleaner",
    "windows",
    "windowsapps",
    "wow6432node",
];
const SHARED_MENUS: &[&str] = &[
    "accessibility",
    "accessories",
    "administrativetools",
    "maintenance",
    "startup",
    "systemtools",
    "windowspowershell",
];

const SHARED_CLASSES: &[&str] = &[
    "appid",
    "clsid",
    "directory",
    "docx",
    "drive",
    "file",
    "folder",
    "html",
    "http",
    "https",
    "interface",
    "jpeg",
    "json",
    "localsettings",
    "mailto",
    "mpeg",
    "pptx",
    "protocols",
    "record",
    "text",
    "tiff",
    "torrent",
    "typelib",
    "webm",
    "webp",
    "xlsx",
];

/// Compare names the way program folders are spelled: "My App", "my-app" and
/// "MyApp" are the same name. Nothing else is treated as similar.
pub fn fold_name(name: &str) -> String {
    name.trim()
        .chars()
        .filter(|c| !matches!(c, ' ' | '-' | '_'))
        .flat_map(char::to_lowercase)
        .collect()
}

fn add(names: &mut Vec<String>, name: &str) {
    let name = fold_name(name);
    if name.chars().count() >= 3 && !SHARED_NAMES.contains(&name.as_str()) && !names.contains(&name)
    {
        names.push(name);
    }
}

/// "Elyx 1.0.3 (x64)" and "Elyx" name the same program. A plain number stays,
/// unless it is the registered version, because it can be part of the name.
fn without_version(entry: &InstallEntry) -> String {
    let registered = entry.version.as_deref().unwrap_or_default().trim();
    let mut name = entry.display_name.trim();
    loop {
        let Some((rest, last)) = name.rsplit_once(char::is_whitespace) else {
            return name.into();
        };
        let word = last
            .trim_matches(|c| matches!(c, '(' | ')' | ','))
            .to_ascii_lowercase();
        let number = word.strip_prefix('v').unwrap_or(&word);
        let version = !number.is_empty()
            && (number == registered.to_ascii_lowercase()
                || (number.contains('.')
                    && number.chars().all(|c| c.is_ascii_digit() || c == '.')));
        let build = matches!(
            word.as_str(),
            "x64" | "x86" | "arm64" | "amd64" | "64-bit" | "32-bit" | "version" | "-" | "user"
        ) && (word != "user" || last.ends_with(')'));
        if !version && !build {
            return name.into();
        }
        name = rest.trim_end();
    }
}

/// Folders the registration pointed at: the install folder, and the folder that
/// held the uninstaller.
pub fn program_folders(entry: &InstallEntry) -> Vec<String> {
    let mut folders = Vec::new();
    if let Some(folder) = entry.install_location.as_deref() {
        folders.push(folder.trim().trim_matches('"').to_owned());
    }
    for command in [&entry.uninstall_command, &entry.quiet_uninstall_command]
        .into_iter()
        .flatten()
    {
        let command = command.trim();
        let program = match command.strip_prefix('"') {
            Some(quoted) => quoted.split('"').next().unwrap_or_default(),
            None => match command.to_ascii_lowercase().find(".exe") {
                Some(end) => &command[..end + 4],
                None => continue,
            },
        }
        .replace('/', r"\");
        if let Some((folder, file)) = program.rsplit_once('\\')
            && file.to_ascii_lowercase().starts_with("unins")
        {
            folders.push(folder.to_owned());
        }
    }
    let mut seen = Vec::new();
    folders.retain(|folder| {
        let folder = normalize_path(folder);
        let keep = folder.contains(r":\") && !seen.contains(&folder);
        seen.push(folder);
        keep
    });
    folders
}

/// Exact names, folded, that the program's own folders and keys may carry.
pub fn program_names(entry: &InstallEntry) -> Vec<String> {
    let mut names = Vec::new();
    let short = without_version(entry);
    for name in [entry.display_name.as_str(), &short] {
        add(&mut names, name);
        for vendor in vendor_names(entry) {
            add(&mut names, &format!("{vendor}{name}"));
            add(&mut names, &format!("{name}{vendor}"));
        }
    }
    for folder in program_folders(entry) {
        if let Some(name) = normalize_path(&folder).rsplit('\\').next() {
            add(&mut names, name);
        }
    }
    names
}

/// Names to look for inside the vendor's own folder. "Contoso Studio" is just
/// "Studio" there.
pub fn names_below_vendor(entry: &InstallEntry) -> Vec<String> {
    let mut names = program_names(entry);
    let short = fold_name(&without_version(entry));
    for vendor in vendor_names(entry) {
        if let Some(rest) = short.strip_prefix(&vendor) {
            add(&mut names, rest);
        }
    }
    names
}

pub fn vendor_names(entry: &InstallEntry) -> Vec<String> {
    let mut names = Vec::new();
    let Some(publisher) = entry.publisher.as_deref() else {
        return names;
    };
    add(&mut names, publisher);
    let mut words: Vec<_> = publisher
        .split([' ', ','])
        .filter(|w| !w.is_empty())
        .collect();
    while words.len() > 1
        && matches!(
            words[words.len() - 1]
                .replace('.', "")
                .to_ascii_lowercase()
                .as_str(),
            "inc"
                | "llc"
                | "ltd"
                | "limited"
                | "gmbh"
                | "corp"
                | "corporation"
                | "co"
                | "company"
                | "ag"
                | "bv"
                | "sa"
                | "ab"
                | "oy"
                | "sro"
                | "srl"
                | "pty"
                | "plc"
        )
    {
        words.pop();
    }
    add(&mut names, &words.concat());
    names
}

/// The product code or the name of the uninstall key, when it is a GUID.
pub fn program_ids(entry: &InstallEntry) -> Vec<String> {
    let key = entry.registry_key.as_deref().unwrap_or_default();
    let mut ids = Vec::new();
    for id in [
        entry.product_id.as_deref().unwrap_or_default(),
        key.rsplit('\\').next().unwrap_or_default(),
    ] {
        let id = fold_name(id.trim_matches(['{', '}']));
        if id.len() == 32 && id.chars().all(|c| c.is_ascii_hexdigit()) && !ids.contains(&id) {
            ids.push(id);
        }
    }
    ids
}

/// The name a folder or shortcut stands for, folded. Updaters keep their
/// downloads in "<name>-updater".
pub fn leaf_name(path: &str) -> String {
    let path = normalize_path(path);
    let leaf = path.rsplit('\\').next().unwrap_or_default();
    let leaf = leaf.strip_suffix(".lnk").unwrap_or(leaf);
    fold_name(leaf.strip_suffix("-updater").unwrap_or(leaf))
}

fn within(path: &str, root: &str) -> bool {
    path == root
        || path
            .strip_prefix(root)
            .is_some_and(|rest| rest.starts_with('\\'))
}

/// Whether one program's own data may sit exactly here, judged by place alone.
pub fn may_hold_program_files(path: &str) -> bool {
    let path = normalize_path(path);
    let parts: Vec<_> = path.split('\\').collect();
    if parts.len() < 3
        || parts[0].len() != 2
        || !parts[0].ends_with(':')
        || parts.iter().any(|part| matches!(*part, "" | "." | ".."))
    {
        return false;
    }
    let below = match &parts[1..] {
        ["users", _, "appdata", "local", "programs", rest @ ..]
        | [
            "users",
            _,
            "appdata",
            "roaming" | "local" | "locallow",
            rest @ ..,
        ]
        | [
            "programdata" | "program files" | "program files (x86)",
            rest @ ..,
        ] => rest,
        [
            "users" | "windows" | "$recycle.bin" | "system volume information" | "recovery",
            ..,
        ] => {
            return false;
        }
        // Another drive or folder, such as D:\Games\Fixture.
        rest => &rest[1..],
    };
    match below {
        ["microsoft", "windows", "start menu", "programs", name, ..] => {
            !SHARED_MENUS.contains(&fold_name(name).as_str())
        }
        [name, ..] => !SHARED_NAMES.contains(&fold_name(name).as_str()),
        [] => false,
    }
}

/// Whether one program's own settings may sit exactly here.
pub fn may_hold_program_settings(key: &str) -> bool {
    let key = normalize_path(key);
    let parts: Vec<_> = key.split('\\').collect();
    match parts.as_slice() {
        ["hkcu" | "hklm", "software", "classes", name, ..] => {
            let name = fold_name(name.strip_prefix('.').unwrap_or(name));
            // Short names are mostly file types that many programs open.
            name.chars().count() >= 4 && !SHARED_CLASSES.contains(&name.as_str())
        }
        ["hkcu" | "hklm", "software", name, ..] => {
            !name.is_empty() && !SHARED_NAMES.contains(&fold_name(name).as_str())
        }
        _ => false,
    }
}

/// The installed program that uses this folder or key, if any. Its name, its
/// vendor's name and its registered folders all count.
pub fn used_by<'a>(root: &str, installed: &'a [InstallEntry]) -> Option<&'a InstallEntry> {
    let root = normalize_path(root);
    // "{product-id}" and the file type ".name" stand for the same program.
    let leaf = leaf_name(&root);
    let leaf = leaf.trim_matches(['{', '}', '.']).to_owned();
    installed.iter().find(|entry| {
        let key = entry.registry_key.clone().into_iter();
        names_below_vendor(entry).contains(&leaf)
            || program_ids(entry).contains(&leaf)
            || vendor_names(entry).contains(&leaf)
            || program_folders(entry).into_iter().chain(key).any(|place| {
                let place = normalize_path(&place);
                within(&place, &root) || within(&root, &place)
            })
    })
}

/// Ownership of a leftover whose program is gone. `installed` must be a
/// complete list of what is installed now.
pub fn uninstalled_owner_matches(target: &CleanupTarget, installed: &[InstallEntry]) -> bool {
    let CleanupTarget::ReviewedLeftover {
        owner_sha256,
        source,
        uninstalled_root: Some(root),
    } = target
    else {
        return false;
    };
    let (path, allowed) = match source {
        ReviewedSource::File { path, .. } => (path, may_hold_program_files(root)),
        ReviewedSource::RegistryKey { path, .. } => (path, may_hold_program_settings(root)),
    };
    let path = normalize_path(path);
    allowed
        && within(&path, &normalize_path(root))
        && !path.split('\\').any(|part| matches!(part, "." | ".."))
        && evaluate_path(&path, &[]) == PathDisposition::Candidate
        && !installed
            .iter()
            .any(|entry| install_entry_identity_hash(entry) == *owner_sha256)
        && used_by(root, installed).is_none()
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::{AccountScope, InstallKind, RegistryView};

    fn entry(name: &str, version: &str, publisher: &str) -> InstallEntry {
        InstallEntry {
            stable_id: name.into(),
            display_name: name.into(),
            version: Some(version.into()),
            publisher: Some(publisher.into()),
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
        }
    }

    #[test]
    fn names_drop_the_version_but_keep_numbers_that_belong_to_the_name() {
        for (name, version, expected) in [
            ("Glimmer 1.0.3", "1.0.3", "glimmer"),
            ("Glimmer 1.0.3 (x64)", "", "glimmer"),
            ("Glimmer version v2.4", "", "glimmer"),
            ("Glimmer (User)", "3", "glimmer"),
            ("Glimmer 11", "11", "glimmer"),
            ("Glimmer 11", "11.2.0", "glimmer11"),
            ("My Glimmer-App", "", "myglimmerapp"),
        ] {
            let names = program_names(&entry(name, version, ""));
            assert_eq!(names.last().unwrap(), expected, "{name}");
        }
        // Names that say nothing about the program never match a folder.
        for name in ["Setup 1.0", "Microsoft", "Updater", "Go 1.22.1"] {
            let names = program_names(&entry(name, "", ""));
            assert!(!names.contains(&fold_name(name.split(' ').next().unwrap())));
        }
        let vendor = entry("Contoso Studio 4.1", "4.1", "Contoso Ltd.");
        assert_eq!(vendor_names(&vendor), ["contosoltd.", "contoso"]);
        assert!(names_below_vendor(&vendor).contains(&"studio".into()));
        assert!(!program_names(&vendor).contains(&"studio".into()));
    }

    #[test]
    fn the_uninstaller_names_the_program_folder() {
        let mut gone = entry("Glimmer 1.0.3", "1.0.3", "");
        gone.uninstall_command = Some(
            r#""C:\Users\me\AppData\Local\Programs\glim-desk\Uninstall Glimmer.exe" /currentuser"#
                .into(),
        );
        assert_eq!(
            program_folders(&gone),
            [r"C:\Users\me\AppData\Local\Programs\glim-desk"]
        );
        assert!(program_names(&gone).contains(&"glimdesk".into()));
        gone.uninstall_command = Some(r"C:\Windows\System32\msiexec.exe /X{1}".into());
        assert!(program_folders(&gone).is_empty());
    }

    #[test]
    fn only_places_for_one_program_can_be_a_root() {
        for path in [
            r"C:\Users\me\AppData\Roaming\Glimmer",
            r"c:\users\me\appdata\local\programs\glimmer",
            r"C:\ProgramData\Glimmer",
            r"C:\Program Files (x86)\Glimmer",
            r"D:\Games\Glimmer",
            r"C:\ProgramData\Microsoft\Windows\Start Menu\Programs\Glimmer.lnk",
        ] {
            assert!(may_hold_program_files(path), "{path}");
        }
        for path in [
            r"C:\",
            r"C:\Glimmer",
            r"C:\Users\me",
            r"C:\Users\me\Documents\Glimmer",
            r"C:\Users\me\AppData\Local",
            r"C:\Users\me\AppData\Local\Programs",
            r"C:\Users\me\AppData\Local\Temp\Glimmer",
            r"C:\Users\me\AppData\Local\Microsoft\Glimmer",
            r"C:\Users\me\AppData\Local\WCleaner\BackupVault",
            r"C:\Users\me\AppData\Local\Glimmer\..\Other",
            r"C:\ProgramData\Microsoft\Windows\Start Menu\Programs\Startup\Glimmer.lnk",
            r"C:\Windows\Glimmer",
            r"C:\Program Files\Common Files\Glimmer",
            r"\\server\share\Glimmer",
            r"Glimmer\Data\Cache",
        ] {
            assert!(!may_hold_program_files(path), "{path}");
        }
        for (key, allowed) in [
            (r"HKCU\Software\Glimmer", true),
            (r"HKLM\Software\Northwind\Glimmer", true),
            (r"HKCU\Software\Classes\.glimmer", true),
            (r"HKCU\Software\Classes\.pdf", false),
            (r"HKCU\Software\Classes\.docx", false),
            (r"HKCU\Software\Classes\CLSID", false),
            (r"HKCU\Software\Classes", false),
            (r"HKCU\Software", false),
            (r"HKCU\Software\Microsoft\Glimmer", false),
            (r"HKLM\System\CurrentControlSet\Services\Glimmer", false),
            (r"HKU\S-1-5-21-1\Software\Glimmer", false),
        ] {
            assert_eq!(may_hold_program_settings(key), allowed, "{key}");
        }
    }

    #[test]
    fn a_gone_program_owns_its_folder_only_while_nothing_installed_uses_it() {
        let gone = entry("Glimmer 1.0.3", "1.0.3", "Northwind");
        let root = r"C:\Users\me\AppData\Roaming\Glimmer";
        let leftover = |path: &str, root: &str| CleanupTarget::ReviewedLeftover {
            owner_sha256: install_entry_identity_hash(&gone),
            source: ReviewedSource::File {
                path: path.into(),
                file_id: "1".into(),
                sha256: "0".repeat(64),
            },
            uninstalled_root: Some(root.into()),
        };
        let file = leftover(r"c:\users\me\appdata\roaming\glimmer\logs\a.log", root);
        let other = entry("Atlas", "1", "Contoso");
        assert!(uninstalled_owner_matches(
            &file,
            std::slice::from_ref(&other)
        ));

        assert!(!uninstalled_owner_matches(
            &file,
            std::slice::from_ref(&gone)
        ));
        let newer = entry("Glimmer 2.0.0", "2.0.0", "Northwind");
        assert!(!uninstalled_owner_matches(&file, &[newer]));
        let mut inside = other.clone();
        inside.install_location = Some(format!(r"{root}\plugins\atlas"));
        assert!(!uninstalled_owner_matches(&file, &[inside]));
        // The vendor's folder stays while another of its programs is there.
        let sibling = entry("Atlas", "1", "Glimmer");
        assert!(!uninstalled_owner_matches(&file, &[sibling]));

        for (path, root) in [
            (r"C:\Users\me\AppData\Roaming\Glimmer Pro\a.log", root),
            (r"C:\Users\me\AppData\Roaming\Glimmer\..\Other\a.log", root),
            (
                r"C:\Users\me\AppData\Roaming\Other\a.log",
                r"C:\Users\me\AppData\Roaming",
            ),
        ] {
            assert!(
                !uninstalled_owner_matches(&leftover(path, root), &[]),
                "{path}"
            );
        }
        let key = |view| CleanupTarget::ReviewedLeftover {
            owner_sha256: install_entry_identity_hash(&gone),
            source: ReviewedSource::RegistryKey {
                path: r"hkcu\software\glimmer\window".into(),
                view,
                sha256: "0".repeat(64),
            },
            uninstalled_root: Some(r"hkcu\software\glimmer".into()),
        };
        assert!(uninstalled_owner_matches(&key(RegistryView::X64), &[other]));
    }
}
