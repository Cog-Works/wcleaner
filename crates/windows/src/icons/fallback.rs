use super::{location, on_fixed_drive, program_icon};
use crate::{canonical_msi_product_code, current_user_sid, wide_null, wide_string};
use std::path::Path;
use wcleaner_core::{AccountScope, InstallEntry, InstallKind, RegistryView};

#[derive(Clone, Copy)]
enum Family<'a> {
    Python {
        version: &'a str,
        tag: &'a str,
        x64: bool,
    },
    Launcher,
    Red,
    Riot,
}

fn family(entry: &InstallEntry) -> Option<Family<'_>> {
    let name = &entry.display_name;
    let publisher = entry.publisher.as_deref()?;
    if name.len() > 160 {
        return None;
    }
    if entry.kind == InstallKind::Msi
        && publisher.eq_ignore_ascii_case("Python Software Foundation")
    {
        if name == "Python Launcher" {
            return Some(Family::Launcher);
        }
        let (label, x64) = if let Some(s) = name.strip_suffix(" (64-bit)") {
            (s, true)
        } else {
            (name.strip_suffix(" (32-bit)")?, false)
        };
        let (version, role) = label.strip_prefix("Python ")?.split_once(' ')?;
        if !matches!(
            role,
            "pip Bootstrap"
                | "Standard Library"
                | "Tcl/Tk Support"
                | "Tcl/Tk and IDLE"
                | "Test Suite"
                | "Core Interpreter"
                | "Executables"
                | "Development Libraries"
                | "Documentation"
                | "Utility Scripts"
                | "Add to Path"
        ) {
            return None;
        }
        let (tag, patch) = version.rsplit_once('.')?;
        let (major, minor) = tag.split_once('.')?;
        if [major, minor, patch].iter().any(|part| {
            part.is_empty() || part.len() > 6 || !part.bytes().all(|b| b.is_ascii_digit())
        }) {
            return None;
        }
        return Some(Family::Python { version, tag, x64 });
    }
    if name.eq_ignore_ascii_case("REDlauncher") && publisher.eq_ignore_ascii_case("CD Projekt RED")
    {
        Some(Family::Red)
    } else if name.eq_ignore_ascii_case("Riot Client")
        && (publisher.eq_ignore_ascii_case("Riot Games")
            || publisher.eq_ignore_ascii_case("Riot Games, Inc."))
    {
        Some(Family::Riot)
    } else {
        None
    }
}

fn child(root: &str, name: &str) -> Option<String> {
    // A malformed or relative root must not turn into a resource in a different directory.
    if root.len() > 960 || root.is_empty() || root.ends_with(r"\\") {
        return None;
    }
    let path = format!(r"{}\{name}", root.trim_end_matches('\\'));
    location::parse(&path, |_| None).map(|(path, _)| path)
}

fn same_or_child(path: &str, root: &str) -> bool {
    path.get(..root.len())
        .is_some_and(|p| p.eq_ignore_ascii_case(root))
        && path.as_bytes().get(root.len()) == Some(&b'\\')
}

fn corroborated_product_code(entry: &InstallEntry, user: bool) -> Option<String> {
    let code = entry.product_id.as_deref().filter(|id| id.len() == 38)?;
    let code = canonical_msi_product_code(code)?;
    if let Some(key) = entry.registry_key.as_deref() {
        let (parent, terminal) = key.rsplit_once('\\')?;
        let hive = if user { "HKCU" } else { "HKLM" };
        let expected = format!(r"{hive}\{}", crate::UNINSTALL_KEY);
        if !parent.eq_ignore_ascii_case(&expected)
            || canonical_msi_product_code(terminal).as_deref() != Some(code.as_str())
        {
            return None;
        }
    }
    Some(code)
}

fn msi_icon(code: &str, user: bool) -> Option<Vec<u8>> {
    use windows::{
        Win32::System::ApplicationInstallationAndServicing::{
            MSIINSTALLCONTEXT_MACHINE, MSIINSTALLCONTEXT_USERMANAGED,
            MSIINSTALLCONTEXT_USERUNMANAGED, MsiGetProductInfoExW,
        },
        core::{PCWSTR, PWSTR, w},
    };
    let code = wide_null(code);
    let contexts = if user {
        &[
            MSIINSTALLCONTEXT_USERMANAGED,
            MSIINSTALLCONTEXT_USERUNMANAGED,
        ][..]
    } else {
        &[MSIINSTALLCONTEXT_MACHINE][..]
    };
    // ProductIcon is registered MSI data. Don't open, source or invoke an MSI.
    let mut chosen: Option<String> = None;
    for &context in contexts {
        let mut buf = [0u16; 1024];
        let mut len = buf.len() as u32;
        // SAFETY: All pointers refer to live buffers, and null SID selects the
        // calling user for per-user lookups. This only reads installed metadata.
        if unsafe {
            MsiGetProductInfoExW(
                PCWSTR(code.as_ptr()),
                PCWSTR::null(),
                context,
                w!("ProductIcon"),
                Some(PWSTR::from_raw(buf.as_mut_ptr())),
                Some(&mut len),
            )
        } != 0
        {
            continue;
        }
        let icon = wide_string(&buf).filter(|s| !s.is_empty())?;
        if chosen
            .as_ref()
            .is_some_and(|other| !other.eq_ignore_ascii_case(&icon))
        {
            return None;
        }
        chosen = Some(icon);
    }
    let icon = chosen?;
    let (path, _) = location::parse(&icon, |_| None)?;
    let system = std::env::var("SystemRoot")
        .ok()
        .map(|root| format!(r"{}\Installer", root.trim_end_matches('\\')));
    // A package can keep its icon in the profile of whoever installed it, also
    // when it is registered for the whole machine.
    let own = ["APPDATA", "LOCALAPPDATA"].map(|name| {
        std::env::var(name)
            .ok()
            .map(|root| format!(r"{}\Microsoft\Installer", root.trim_end_matches('\\')))
    });
    if !system
        .iter()
        .chain(own.iter().flatten())
        .any(|root| same_or_child(&path, root))
    {
        return None;
    }
    program_icon(&icon)
}

fn python_icon(
    entry: &InstallEntry,
    version: &str,
    tag: &str,
    x64: bool,
    user: bool,
) -> Option<Vec<u8>> {
    let view = if x64 {
        RegistryView::X64
    } else {
        RegistryView::X86
    };
    if entry
        .registry_view
        .as_ref()
        .is_some_and(|actual| actual != &view)
    {
        return None;
    }
    let hive = if user {
        windows_registry::CURRENT_USER
    } else {
        windows_registry::LOCAL_MACHINE
    };
    let mut options = hive.options();
    options.read();
    if x64 {
        options.wow64_64();
    } else {
        options.wow64_32();
    }
    let path = format!(r"Software\Python\PythonCore\{tag}");
    let runtime = options.open(&path).ok()?;
    let arch = if x64 { "64bit" } else { "32bit" };
    if runtime.get_string("Version").ok()?.as_str() != version
        || runtime.get_string("SysArchitecture").ok()?.as_str() != arch
    {
        return None;
    }
    let install = runtime.open("InstallPath").ok()?;
    let root = install.get_string("").ok()?;
    if entry.install_location.as_deref().is_some_and(|entry_root| {
        !entry_root
            .trim_end_matches('\\')
            .eq_ignore_ascii_case(root.trim_end_matches('\\'))
    }) {
        return None;
    }
    let exe = child(&root, "python.exe")?;
    if !install
        .get_string("ExecutablePath")
        .ok()?
        .eq_ignore_ascii_case(&exe)
    {
        return None;
    }
    program_icon(&exe)
}

pub fn has_program_icon_fallback(entry: &InstallEntry) -> bool {
    family(entry).is_some()
        || (entry.kind == InstallKind::Msi
            && entry.product_id.as_deref().is_some_and(|id| id.len() == 38))
        || entry.install_location.is_some()
        || uninstaller(entry).is_some()
}

/// The registered uninstaller, when it is the program's own file. Windows
/// tools such as msiexec.exe or rundll32.exe show the wrong icon.
fn uninstaller(entry: &InstallEntry) -> Option<String> {
    let command = entry
        .uninstall_command
        .as_deref()
        .or(entry.quiet_uninstall_command.as_deref())?
        .trim();
    let program = if let Some(quoted) = command.strip_prefix('"') {
        quoted.split_once('"')?.0
    } else {
        // An unquoted path with spaces ends at its extension.
        let end = command.to_ascii_lowercase().find(".exe")? + 4;
        command.get(..end)?
    };
    let (path, _) = location::parse(program, |name| std::env::var(name).ok())?;
    let windows = std::env::var("SystemRoot").ok()?;
    (!same_or_child(&path, windows.trim_end_matches('\\'))).then_some(path)
}

fn letters(text: &str) -> String {
    text.chars()
        .filter(|c| c.is_alphanumeric())
        .flat_map(char::to_lowercase)
        .collect()
}

/// How well a file name fits the program's name. Lower is better, and `None`
/// is no match. A folder can hold many tools, so an unrelated one never
/// lends its icon.
fn name_rank(display_name: &str, file_stem: &str) -> Option<u8> {
    let (name, stem) = (letters(display_name), letters(file_stem));
    if stem.len() < 3
        || name.len() < 3
        || ["unins", "setup", "update", "crash", "helper"]
            .iter()
            .any(|word| stem.contains(word) && !name.contains(word))
    {
        return None;
    }
    let first = letters(display_name.split_whitespace().next().unwrap_or_default());
    if stem == name {
        Some(0)
    } else if stem.starts_with(&name) {
        Some(1)
    } else if name.starts_with(&stem) {
        Some(2)
    } else if first.len() >= 4 && stem.starts_with(&first) {
        Some(3)
    } else {
        None
    }
}

/// Programs in `folder` that carry the program's name, best match first.
fn named_programs(folder: &str, display_name: &str) -> Vec<String> {
    const MAX_LISTED: usize = 512;
    const MAX_TRIED: usize = 4;
    // The same rules as for a registered icon, before the folder is touched.
    let folder = folder.trim().trim_matches('"').replace('/', r"\");
    let Some(probe) = child(&folder, "a.exe") else {
        return Vec::new();
    };
    if !on_fixed_drive(&probe) {
        return Vec::new();
    }
    let Ok(entries) = std::fs::read_dir(folder.trim_end_matches('\\')) else {
        return Vec::new();
    };
    let mut found = entries
        .take(MAX_LISTED)
        .flatten()
        .filter_map(|entry| {
            let name = entry.file_name().into_string().ok()?;
            let (stem, extension) = name.rsplit_once('.')?;
            let rank = extension
                .eq_ignore_ascii_case("exe")
                .then(|| name_rank(display_name, stem))??;
            Some((rank, name.len(), child(&folder, &name)?))
        })
        .collect::<Vec<_>>();
    found.sort();
    found.truncate(MAX_TRIED);
    found.into_iter().map(|(.., path)| path).collect()
}

/// The program next to its registration: in the install folder, beside the
/// uninstaller, or at last the uninstaller itself.
fn nearby_icon(entry: &InstallEntry) -> Option<Vec<u8>> {
    let uninstaller = uninstaller(entry);
    let beside = uninstaller
        .as_deref()
        .and_then(|path| Path::new(path).parent())
        .map(|folder| folder.to_string_lossy().into_owned());
    // The path is quoted because program_icon reads a trailing ",1" as an index.
    let icon = |path: String| program_icon(&format!("\"{path}\""));
    entry
        .install_location
        .iter()
        .chain(beside.iter())
        .flat_map(|folder| named_programs(folder, &entry.display_name))
        .find_map(icon)
        .or_else(|| uninstaller.clone().and_then(icon))
}

pub fn program_icon_for_entry(entry: &InstallEntry, display_icon: Option<&str>) -> Option<Vec<u8>> {
    if let Some(icon) = display_icon.and_then(program_icon) {
        return Some(icon);
    }
    let user = entry.account_scope == AccountScope::CurrentUser
        && entry.owner_sid.as_ref().is_some_and(|owner| {
            current_user_sid().is_some_and(|sid| sid.eq_ignore_ascii_case(owner))
        });
    let machine = entry.account_scope == AccountScope::Machine && entry.owner_sid.is_none();
    if !(user || machine) {
        return None;
    }
    if entry.kind == InstallKind::Msi
        && let Some(code) = corroborated_product_code(entry, user)
        && let Some(icon) = msi_icon(&code, user)
    {
        return Some(icon);
    }
    family(entry)
        .and_then(|app| family_icon(entry, app, user))
        .or_else(|| nearby_icon(entry))
}

fn family_icon(entry: &InstallEntry, app: Family<'_>, user: bool) -> Option<Vec<u8>> {
    if let Family::Python { version, tag, x64 } = app {
        return python_icon(entry, version, tag, x64, user);
    }
    let local = user.then(|| std::env::var("LOCALAPPDATA").ok()).flatten();
    let windows = (!user).then(|| std::env::var("SystemRoot").ok()).flatten();
    let path = vendor_icon_path(
        app,
        user,
        entry.install_location.as_deref(),
        local.as_deref(),
        windows.as_deref(),
    )?;
    program_icon(&path)
}

fn vendor_icon_path(
    app: Family<'_>,
    user: bool,
    registered: Option<&str>,
    local: Option<&str>,
    windows: Option<&str>,
) -> Option<String> {
    // Only same-scope established roots. A plausible directory leaf in ARP
    // is not enough evidence, and a custom Riot install remains a miss.
    let (root, exe) = match (app, user) {
        (Family::Red, true) => (
            format!(
                r"{}\Programs\CD Projekt Red\REDlauncher",
                local?.trim_end_matches('\\')
            ),
            "REDlauncher.exe",
        ),
        (Family::Launcher, true) => (
            format!(
                r"{}\Programs\Python\Launcher",
                local?.trim_end_matches('\\')
            ),
            "py.exe",
        ),
        (Family::Launcher, false) => (windows?.to_owned(), "py.exe"),
        (Family::Riot, false) if registered.is_some() => (
            r"C:\Riot Games\Riot Client".into(),
            "RiotClientServices.exe",
        ),
        _ => return None,
    };
    if registered.is_some_and(|r| {
        !r.trim_end_matches('\\')
            .eq_ignore_ascii_case(root.trim_end_matches('\\'))
    }) {
        return None;
    }
    child(&root, exe)
}

#[cfg(test)]
mod tests {
    use super::*;

    fn msi_entry(key: Option<&str>, product: &str) -> InstallEntry {
        InstallEntry {
            stable_id: "msi-icon-fixture".into(),
            display_name: "Fixture".into(),
            version: None,
            publisher: None,
            install_location: None,
            uninstall_command: None,
            quiet_uninstall_command: None,
            registry_key: key.map(str::to_owned),
            product_id: Some(product.into()),
            owner_sid: None,
            registry_view: None,
            account_scope: AccountScope::Machine,
            kind: InstallKind::Msi,
            size_bytes: None,
            system_component: false,
            hidden: false,
        }
    }

    #[test]
    fn msi_cache_requires_exact_registered_product_identity() {
        let a = "{966AC2F7-AB81-4F31-A75D-692B193E5F89}";
        let b = "{966AC2F7-AB81-4F31-A75D-692B193E5F88}";
        let key = format!(r"HKLM\{}\{a}", crate::UNINSTALL_KEY);
        assert_eq!(
            corroborated_product_code(&msi_entry(Some(&key), a), false).as_deref(),
            Some(a)
        );
        assert!(corroborated_product_code(&msi_entry(Some(&key), b), false).is_none());
        assert!(corroborated_product_code(&msi_entry(Some(&key), a), true).is_none());
        assert_eq!(
            corroborated_product_code(&msi_entry(None, a), false).as_deref(),
            Some(a)
        );
    }

    #[test]
    fn a_program_beside_the_registration_must_carry_its_name() {
        for (name, stem, rank) in [
            ("Discord", "Discord", Some(0)),
            ("SignalRgb", "SignalRgbLauncher", Some(1)),
            ("calibre 64bit", "calibre", Some(2)),
            ("Monocode Native", "monocode-gpui", Some(3)),
            ("Discord", "Update", None),
            ("Monocode Native", "Uninstall", None),
            ("Neovim", "tee", None),
            ("Go", "go", None),
            ("Any Video Tool", "anyone", None),
        ] {
            assert_eq!(name_rank(name, stem), rank, "{name} {stem}");
        }
    }

    #[test]
    fn nearby_programs_fill_in_and_windows_tools_never_do() {
        const ICO: &[u8] = include_bytes!("../../../../installer/WCleaner.ico");
        let temp = tempfile::tempdir().unwrap();
        let mut entry = msi_entry(None, "");
        entry.kind = InstallKind::Exe;
        entry.product_id = None;
        entry.display_name = "Fixture App".into();
        assert!(!has_program_icon_fallback(&entry));
        assert!(program_icon_for_entry(&entry, None).is_none());

        // The extractor reads the contents, so an icon file stands in for a
        // program and nothing here can run.
        std::fs::write(temp.path().join("Other.exe"), ICO).unwrap();
        entry.install_location = Some(temp.path().display().to_string());
        assert!(has_program_icon_fallback(&entry));
        assert!(
            program_icon_for_entry(&entry, None).is_none(),
            "an unrelated program lends no icon"
        );
        std::fs::write(temp.path().join("FixtureApp.exe"), ICO).unwrap();
        assert_eq!(
            named_programs(&temp.path().display().to_string(), "Fixture App"),
            [temp.path().join("FixtureApp.exe").display().to_string()]
        );
        let missing = temp.path().join("gone.ico").display().to_string();
        assert!(program_icon_for_entry(&entry, Some(&missing)).is_some());

        entry.install_location = None;
        let own = temp.path().join("remove it.exe");
        std::fs::write(&own, ICO).unwrap();
        for command in [
            format!("\"{}\" /S", own.display()),
            format!("{} /S", own.display()),
        ] {
            entry.uninstall_command = Some(command);
            assert_eq!(uninstaller(&entry), Some(own.display().to_string()));
            assert!(program_icon_for_entry(&entry, None).is_some());
        }
        let windows = std::env::var("SystemRoot").unwrap();
        for command in [
            "MsiExec.exe /X{90632ABF-5B58-497B-AC5D-C2B3A825672B}".to_string(),
            format!(r"{windows}\System32\rundll32.exe shell32.dll"),
            r"\\server\share\remove.exe".into(),
            "winget uninstall fixture".into(),
        ] {
            entry.uninstall_command = Some(command);
            assert_eq!(uninstaller(&entry), None);
        }
    }

    #[test]
    fn launcher_fallbacks_use_only_approved_same_scope_roots() {
        let local = Some(r"C:\Users\Test\AppData\Local");
        let system = Some(r"C:\Windows");
        let red = r"C:\Users\Test\AppData\Local\Programs\CD Projekt Red\REDlauncher";
        let riot = r"C:\Riot Games\Riot Client";
        assert_eq!(
            vendor_icon_path(Family::Red, true, Some(red), local, system),
            Some(format!(r"{red}\REDlauncher.exe"))
        );
        assert!(
            vendor_icon_path(
                Family::Red,
                true,
                Some(r"C:\Temp\REDlauncher"),
                local,
                system
            )
            .is_none()
        );
        assert!(vendor_icon_path(Family::Red, false, Some(red), local, system).is_none());
        assert_eq!(
            vendor_icon_path(Family::Launcher, false, Some(r"c:\windows\"), local, system),
            Some(r"C:\Windows\py.exe".into())
        );
        assert!(
            vendor_icon_path(
                Family::Launcher,
                false,
                Some(r"C:\Temp\Launcher"),
                local,
                system
            )
            .is_none()
        );
        assert_eq!(
            vendor_icon_path(Family::Riot, false, Some(riot), local, system),
            Some(format!(r"{riot}\RiotClientServices.exe"))
        );
        assert!(vendor_icon_path(Family::Riot, false, None, local, system).is_none());
        assert!(vendor_icon_path(Family::Riot, true, Some(riot), local, system).is_none());
    }
}
