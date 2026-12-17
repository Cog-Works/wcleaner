use super::{location, program_icon};
use crate::{canonical_msi_product_code, current_user_sid, wide_null, wide_string};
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
    let local = if user {
        std::env::var("LOCALAPPDATA").ok()
    } else {
        None
    }
    .map(|root| format!(r"{}\Microsoft\Installer", root.trim_end_matches('\\')));
    if !system
        .iter()
        .chain(local.iter())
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
    if entry.kind == InstallKind::Msi {
        let code = corroborated_product_code(entry, user)?;
        if let Some(icon) = msi_icon(&code, user) {
            return Some(icon);
        }
    }
    let app = family(entry)?;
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
