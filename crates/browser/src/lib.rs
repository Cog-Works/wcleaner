use serde::Serialize;
use std::path::{Component, Path, PathBuf};

#[derive(Clone, Debug, Eq, PartialEq, Ord, PartialOrd, Serialize)]
pub enum BrowserKind {
    Chrome,
    Edge,
    Opera,
    Firefox,
    InternetExplorer,
}

#[derive(Clone, Debug, Eq, PartialEq, Serialize)]
pub struct BrowserProfileRoot {
    pub browser: BrowserKind,
    pub profile_id: String,
    pub profile_name: Option<String>,
    pub root: PathBuf,
}

#[derive(Clone, Debug, Eq, PartialEq, Serialize)]
pub struct BrowserExtension {
    pub stable_id: String,
    pub browser: BrowserKind,
    pub profile_id: String,
    pub profile_name: Option<String>,
    pub extension_id: String,
    pub name: Option<String>,
    pub version: Option<String>,
    pub enabled: bool,
    pub managed_or_policy: bool,
    pub install_location: Option<String>,
    pub path: Option<PathBuf>,
}

#[derive(Clone, Debug, Eq, PartialEq, Serialize)]
pub struct BrowserInventoryIssue {
    pub profile_id: String,
    pub path: PathBuf,
    pub detail: String,
}

#[derive(Clone, Debug, Default, Eq, PartialEq, Serialize)]
pub struct BrowserInventoryReport {
    pub extensions: Vec<BrowserExtension>,
    pub issues: Vec<BrowserInventoryIssue>,
}

impl BrowserInventoryReport {
    pub fn merge(&mut self, mut other: BrowserInventoryReport) {
        self.extensions.append(&mut other.extensions);
        self.issues.append(&mut other.issues);
        self.sort();
    }

    fn sort(&mut self) {
        self.extensions.sort_by(|left, right| {
            left.stable_id
                .cmp(&right.stable_id)
                .then(left.extension_id.cmp(&right.extension_id))
        });
        self.issues.sort_by(|left, right| {
            left.profile_id
                .cmp(&right.profile_id)
                .then(left.path.cmp(&right.path))
                .then(left.detail.cmp(&right.detail))
        });
    }
}

pub fn inventory_browser_profiles(roots: &[BrowserProfileRoot]) -> BrowserInventoryReport {
    inventory_browser_profiles_with_metadata_reader(roots, &|path| std::fs::read_to_string(path))
}

fn inventory_browser_profiles_with_metadata_reader<F>(
    roots: &[BrowserProfileRoot],
    read_metadata: &F,
) -> BrowserInventoryReport
where
    F: Fn(&Path) -> std::io::Result<String>,
{
    let mut report = BrowserInventoryReport::default();
    for root in roots {
        let mut profile_report = match root.browser {
            BrowserKind::Chrome | BrowserKind::Edge | BrowserKind::Opera => {
                inventory_chromium_profile(root, read_metadata)
            }
            BrowserKind::Firefox => inventory_firefox_profile(root, read_metadata),
            BrowserKind::InternetExplorer => {
                let mut report = BrowserInventoryReport::default();
                report.issues.push(BrowserInventoryIssue {
                    profile_id: root.profile_id.clone(),
                    path: root.root.clone(),
                    detail: "legacy Internet Explorer inventory requires the registry-backed inventory_internet_explorer_addons adapter".into(),
                });
                report
            }
        };
        report.extensions.append(&mut profile_report.extensions);
        report.issues.append(&mut profile_report.issues);
    }
    report.sort();
    report
}

fn is_inventory_metadata_file(path: &Path) -> bool {
    path.file_name()
        .map(|name| {
            let name = name.to_string_lossy();
            name.eq_ignore_ascii_case("Secure Preferences")
                || name.eq_ignore_ascii_case("Preferences")
                || name.eq_ignore_ascii_case("manifest.json")
                || name.eq_ignore_ascii_case("messages.json")
                || name.eq_ignore_ascii_case("extensions.json")
        })
        .unwrap_or(false)
}

fn read_inventory_metadata_file<F>(path: &Path, read_metadata: &F) -> std::io::Result<String>
where
    F: Fn(&Path) -> std::io::Result<String>,
{
    if !is_inventory_metadata_file(path) {
        return Err(std::io::Error::new(
            std::io::ErrorKind::PermissionDenied,
            "inventory refused to open a non-metadata browser content file",
        ));
    }
    read_metadata(path)
}

fn unavailable_detail(label: &str, error: &std::io::Error) -> String {
    const ERROR_SHARING_VIOLATION: i32 = 32;
    const ERROR_LOCK_VIOLATION: i32 = 33;
    let locked_or_denied = error.kind() == std::io::ErrorKind::PermissionDenied
        || matches!(
            error.raw_os_error(),
            Some(ERROR_SHARING_VIOLATION | ERROR_LOCK_VIOLATION)
        );
    if locked_or_denied {
        format!("{label} unavailable (access denied or locked by another process): {error}")
    } else {
        format!("{label} unavailable: {error}")
    }
}

fn inventory_chromium_profile<F>(
    root: &BrowserProfileRoot,
    read_metadata: &F,
) -> BrowserInventoryReport
where
    F: Fn(&Path) -> std::io::Result<String>,
{
    let mut report = BrowserInventoryReport::default();
    if !root.root.is_dir() {
        report
            .issues
            .push(issue(root, &root.root, "profile root is missing"));
        return report;
    }
    let secure = root.root.join("Secure Preferences");
    let regular = root.root.join("Preferences");
    let preferences_path = if secure.is_file() { secure } else { regular };
    let text = match read_inventory_metadata_file(&preferences_path, read_metadata) {
        Ok(text) => text,
        Err(error) => {
            report.issues.push(issue(
                root,
                &preferences_path,
                &unavailable_detail("preferences", &error),
            ));
            return report;
        }
    };
    let json: serde_json::Value = match serde_json::from_str(&text) {
        Ok(json) => json,
        Err(error) => {
            report.issues.push(issue(
                root,
                &preferences_path,
                &format!("preferences malformed: {error}"),
            ));
            return report;
        }
    };
    let Some(extensions) = json.get("extensions") else {
        return report;
    };
    let Some(extensions) = extensions.as_object() else {
        report.issues.push(issue(
            root,
            &preferences_path,
            "preferences malformed: extensions is not an object",
        ));
        return report;
    };
    let Some(settings_value) = extensions.get("settings") else {
        return report;
    };
    let Some(settings) = settings_value.as_object() else {
        report.issues.push(issue(
            root,
            &preferences_path,
            "preferences malformed: extensions.settings is not an object",
        ));
        return report;
    };
    for (extension_id, entry) in settings {
        let Some(entry) = entry.as_object() else {
            report.issues.push(issue(
                root,
                &preferences_path,
                &format!("preferences malformed: extension entry {extension_id} is not an object"),
            ));
            continue;
        };
        let state = entry.get("state").and_then(|value| value.as_i64());
        let enabled = state == Some(1);
        let location = entry.get("location").map(|value| match value {
            serde_json::Value::String(text) => text.clone(),
            other => other.to_string(),
        });
        let managed_or_policy = location.as_deref().is_some_and(|location| {
            let normalized = location.to_ascii_lowercase();
            normalized.contains("policy") || normalized == "5" || normalized == "6"
        }) || entry
            .get("was_installed_by_default")
            .and_then(|value| value.as_bool())
            == Some(true)
            || entry
                .get("was_installed_by_oem")
                .and_then(|value| value.as_bool())
                == Some(true);
        let relative_path = entry.get("path").and_then(|value| value.as_str());
        let path = relative_path.and_then(|path| chromium_extension_path(&root.root, path));
        let manifest = match entry.get("manifest") {
            Some(value) if value.is_object() => Some(value.clone()),
            Some(_) => {
                report.issues.push(issue(
                    root,
                    &preferences_path,
                    &format!(
                        "preferences malformed: embedded manifest for {extension_id} is not an object"
                    ),
                ));
                None
            }
            None => path
                .as_ref()
                .and_then(|path| read_chromium_manifest(root, path, &mut report, read_metadata)),
        };
        let (name, version) = chromium_manifest_metadata(
            manifest.as_ref(),
            path.as_deref(),
            root,
            &mut report,
            read_metadata,
        );
        report.extensions.push(extension(
            root,
            extension_id,
            ExtensionMetadata {
                name,
                version,
                enabled,
                managed_or_policy,
                install_location: location,
                path,
            },
        ));
    }
    report
}

fn read_chromium_manifest<F>(
    root: &BrowserProfileRoot,
    extension_root: &Path,
    report: &mut BrowserInventoryReport,
    read_metadata: &F,
) -> Option<serde_json::Value>
where
    F: Fn(&Path) -> std::io::Result<String>,
{
    let path = extension_root.join("manifest.json");
    match read_inventory_metadata_file(&path, read_metadata) {
        Ok(text) => match serde_json::from_str::<serde_json::Value>(&text) {
            Ok(json) if json.is_object() => Some(json),
            Ok(_) => {
                report.issues.push(issue(
                    root,
                    &path,
                    "extension manifest malformed: root value is not an object",
                ));
                None
            }
            Err(error) => {
                report.issues.push(issue(
                    root,
                    &path,
                    &format!("extension manifest malformed: {error}"),
                ));
                None
            }
        },
        Err(error) => {
            report.issues.push(issue(
                root,
                &path,
                &unavailable_detail("extension manifest", &error),
            ));
            None
        }
    }
}

fn chromium_manifest_metadata<F>(
    manifest: Option<&serde_json::Value>,
    extension_root: Option<&Path>,
    root: &BrowserProfileRoot,
    report: &mut BrowserInventoryReport,
    read_metadata: &F,
) -> (Option<String>, Option<String>)
where
    F: Fn(&Path) -> std::io::Result<String>,
{
    let Some(manifest) = manifest else {
        return (None, None);
    };
    let raw_name = manifest
        .get("name")
        .and_then(|value| value.as_str())
        .map(str::to_string);
    let name = raw_name.map(|name| {
        resolve_chromium_message(manifest, extension_root, &name, root, report, read_metadata)
    });
    let version = manifest
        .get("version")
        .and_then(|value| value.as_str())
        .map(str::to_string);
    (name, version)
}

fn resolve_chromium_message<F>(
    manifest: &serde_json::Value,
    extension_root: Option<&Path>,
    value: &str,
    root: &BrowserProfileRoot,
    report: &mut BrowserInventoryReport,
    read_metadata: &F,
) -> String
where
    F: Fn(&Path) -> std::io::Result<String>,
{
    let Some(message_name) = value
        .strip_prefix("__MSG_")
        .and_then(|value| value.strip_suffix("@@"))
    else {
        return value.to_string();
    };
    let locale = manifest
        .get("default_locale")
        .and_then(|value| value.as_str())
        .unwrap_or("en");
    let Some(extension_root) = extension_root else {
        return value.to_string();
    };
    if !extension_root.is_dir() {
        return value.to_string();
    }
    let messages_path = extension_root
        .join("_locales")
        .join(locale)
        .join("messages.json");
    let text = match read_inventory_metadata_file(&messages_path, read_metadata) {
        Ok(text) => text,
        Err(error) => {
            report.issues.push(issue(
                root,
                &messages_path,
                &unavailable_detail("extension locale messages", &error),
            ));
            return value.to_string();
        }
    };
    let json = match serde_json::from_str::<serde_json::Value>(&text) {
        Ok(json) if json.is_object() => json,
        Ok(_) => {
            report.issues.push(issue(
                root,
                &messages_path,
                "extension locale messages malformed: root value is not an object",
            ));
            return value.to_string();
        }
        Err(error) => {
            report.issues.push(issue(
                root,
                &messages_path,
                &format!("extension locale messages malformed: {error}"),
            ));
            return value.to_string();
        }
    };
    find_case_insensitive_message(&json, message_name).unwrap_or_else(|| value.to_string())
}

fn find_case_insensitive_message(json: &serde_json::Value, wanted: &str) -> Option<String> {
    json.as_object()?.iter().find_map(|(key, value)| {
        if !key.eq_ignore_ascii_case(wanted) {
            return None;
        }
        value
            .get("message")
            .and_then(|value| value.as_str())
            .map(str::to_string)
    })
}

fn inventory_firefox_profile<F>(
    root: &BrowserProfileRoot,
    read_metadata: &F,
) -> BrowserInventoryReport
where
    F: Fn(&Path) -> std::io::Result<String>,
{
    let mut report = BrowserInventoryReport::default();
    if !root.root.is_dir() {
        report
            .issues
            .push(issue(root, &root.root, "profile root is missing"));
        return report;
    }
    let path = root.root.join("extensions.json");
    let text = match read_inventory_metadata_file(&path, read_metadata) {
        Ok(text) => text,
        Err(error) => {
            report.issues.push(issue(
                root,
                &path,
                &unavailable_detail("extensions inventory", &error),
            ));
            return report;
        }
    };
    let json: serde_json::Value = match serde_json::from_str(&text) {
        Ok(json) => json,
        Err(error) => {
            report.issues.push(issue(
                root,
                &path,
                &format!("extensions inventory malformed: {error}"),
            ));
            return report;
        }
    };
    let Some(addons_value) = json.get("addons") else {
        report.issues.push(issue(
            root,
            &path,
            "extensions inventory malformed: addons array is missing",
        ));
        return report;
    };
    let Some(addons) = addons_value.as_array() else {
        report.issues.push(issue(
            root,
            &path,
            "extensions inventory malformed: addons is not an array",
        ));
        return report;
    };
    for addon in addons {
        let Some(addon) = addon.as_object() else {
            report.issues.push(issue(
                root,
                &path,
                "extensions inventory malformed: addon entry is not an object",
            ));
            continue;
        };
        if addon.get("type").and_then(|value| value.as_str()) != Some("extension") {
            continue;
        }
        let Some(extension_id) = addon.get("id").and_then(|value| value.as_str()) else {
            report
                .issues
                .push(issue(root, &path, "Firefox extension is missing an id"));
            continue;
        };
        let locale = addon.get("defaultLocale");
        let name = locale
            .and_then(|value| value.get("name"))
            .and_then(|value| value.as_str())
            .map(str::to_string);
        let version = addon
            .get("version")
            .and_then(|value| value.as_str())
            .or_else(|| {
                locale
                    .and_then(|value| value.get("version"))
                    .and_then(|value| value.as_str())
            })
            .map(str::to_string);
        let enabled = addon.get("active").and_then(|value| value.as_bool()) == Some(true)
            && addon.get("userDisabled").and_then(|value| value.as_bool()) != Some(true);
        let managed_or_policy =
            addon.get("isSystem").and_then(|value| value.as_bool()) == Some(true);
        report.extensions.push(extension(
            root,
            extension_id,
            ExtensionMetadata {
                name,
                version,
                enabled,
                managed_or_policy,
                install_location: addon
                    .get("location")
                    .and_then(|value| value.as_str())
                    .map(str::to_string),
                path: addon
                    .get("path")
                    .and_then(|value| value.as_str())
                    .and_then(|path| safe_profile_relative_path(&root.root, path)),
            },
        ));
    }
    report
}

struct ExtensionMetadata {
    name: Option<String>,
    version: Option<String>,
    enabled: bool,
    managed_or_policy: bool,
    install_location: Option<String>,
    path: Option<PathBuf>,
}

fn extension(
    root: &BrowserProfileRoot,
    extension_id: &str,
    metadata: ExtensionMetadata,
) -> BrowserExtension {
    let browser = format!("{:?}", root.browser).to_ascii_lowercase();
    BrowserExtension {
        stable_id: format!("{browser}|{}|{}", root.profile_id, extension_id),
        browser: root.browser.clone(),
        profile_id: root.profile_id.clone(),
        profile_name: root.profile_name.clone(),
        extension_id: extension_id.into(),
        name: metadata.name,
        version: metadata.version,
        enabled: metadata.enabled,
        managed_or_policy: metadata.managed_or_policy,
        install_location: metadata.install_location,
        path: metadata.path,
    }
}

fn chromium_extension_path(profile_root: &Path, relative: &str) -> Option<PathBuf> {
    safe_profile_relative_path(&profile_root.join("Extensions"), relative)
}

fn safe_profile_relative_path(root: &Path, relative: &str) -> Option<PathBuf> {
    let relative_path = Path::new(relative);
    if relative_path.is_absolute()
        || relative_path.components().any(|component| {
            matches!(
                component,
                Component::ParentDir | Component::RootDir | Component::Prefix(_)
            )
        })
    {
        return None;
    }
    Some(root.join(relative_path))
}

fn issue(root: &BrowserProfileRoot, path: &Path, detail: &str) -> BrowserInventoryIssue {
    BrowserInventoryIssue {
        profile_id: root.profile_id.clone(),
        path: path.to_path_buf(),
        detail: detail.into(),
    }
}

pub fn discover_chromium_profile_roots(
    browser: BrowserKind,
    user_data_root: &Path,
) -> Vec<BrowserProfileRoot> {
    let mut profiles = Vec::new();
    for candidate in chromium_profile_dir_candidates(user_data_root) {
        let profile_id = candidate
            .file_name()
            .map(|name| name.to_string_lossy().to_string())
            .unwrap_or_else(|| "unknown".into());
        profiles.push(BrowserProfileRoot {
            browser: browser.clone(),
            profile_id: profile_id.clone(),
            profile_name: chromium_profile_name(&candidate).or_else(|| Some(profile_id.clone())),
            root: candidate,
        });
    }
    profiles.sort_by(|left, right| left.profile_id.cmp(&right.profile_id));
    profiles
}

fn chromium_profile_dir_candidates(user_data_root: &Path) -> Vec<PathBuf> {
    let mut output = Vec::new();
    let default = user_data_root.join("Default");
    if default.is_dir() {
        output.push(default);
    }
    if let Ok(entries) = std::fs::read_dir(user_data_root) {
        let mut named = entries
            .flatten()
            .map(|entry| entry.path())
            .filter(|path| {
                path.is_dir()
                    && path
                        .file_name()
                        .map(|name| name.to_string_lossy().starts_with("Profile "))
                        .unwrap_or(false)
            })
            .collect::<Vec<_>>();
        named.sort();
        output.extend(named);
    }
    output
}

fn chromium_profile_name(profile_root: &Path) -> Option<String> {
    for file in ["Secure Preferences", "Preferences"] {
        let Ok(text) = std::fs::read_to_string(profile_root.join(file)) else {
            continue;
        };
        let Ok(json) = serde_json::from_str::<serde_json::Value>(&text) else {
            continue;
        };
        if let Some(name) = json
            .get("profile")
            .and_then(|value| value.get("name"))
            .and_then(|value| value.as_str())
        {
            return Some(name.into());
        }
    }
    None
}

pub fn discover_browser_profile_roots(
    local_app_data: Option<&Path>,
    roaming_app_data: Option<&Path>,
) -> Vec<BrowserProfileRoot> {
    let mut roots = Vec::new();
    if let Some(local_app_data) = local_app_data {
        roots.extend(discover_chromium_profile_roots(
            BrowserKind::Chrome,
            &local_app_data
                .join("Google")
                .join("Chrome")
                .join("User Data"),
        ));
        roots.extend(discover_chromium_profile_roots(
            BrowserKind::Edge,
            &local_app_data
                .join("Microsoft")
                .join("Edge")
                .join("User Data"),
        ));
    }
    if let Some(roaming_app_data) = roaming_app_data {
        let opera = roaming_app_data.join("Opera Software").join("Opera Stable");
        if opera.is_dir() {
            roots.push(discover_opera_profile_root(&opera));
        }
        roots.extend(discover_firefox_profile_roots(
            &roaming_app_data
                .join("Mozilla")
                .join("Firefox")
                .join("Profiles"),
        ));
    }
    roots.sort_by(|left, right| {
        left.browser
            .cmp(&right.browser)
            .then(left.profile_id.cmp(&right.profile_id))
    });
    roots
}

pub fn discover_opera_profile_root(opera_root: &Path) -> BrowserProfileRoot {
    BrowserProfileRoot {
        browser: BrowserKind::Opera,
        profile_id: "opera-stable".into(),
        profile_name: Some("Opera Stable".into()),
        root: opera_root.to_path_buf(),
    }
}

pub fn discover_firefox_profile_roots(profiles_root: &Path) -> Vec<BrowserProfileRoot> {
    let mut profiles = Vec::new();
    if let Ok(entries) = std::fs::read_dir(profiles_root) {
        for path in entries.flatten().map(|entry| entry.path()) {
            if !path.is_dir() {
                continue;
            }
            let profile_id = path
                .file_name()
                .map(|name| name.to_string_lossy().to_string())
                .unwrap_or_else(|| "unknown".into());
            profiles.push(BrowserProfileRoot {
                browser: BrowserKind::Firefox,
                profile_name: Some(profile_id.clone()),
                profile_id,
                root: path,
            });
        }
    }
    profiles.sort_by(|left, right| left.profile_id.cmp(&right.profile_id));
    profiles
}

#[derive(Clone, Copy, Debug, Eq, PartialEq, Ord, PartialOrd)]
pub enum InternetExplorerRegistryHive {
    CurrentUser,
    LocalMachine,
}

impl InternetExplorerRegistryHive {
    fn slug(self) -> &'static str {
        match self {
            Self::CurrentUser => "hkcu",
            Self::LocalMachine => "hklm",
        }
    }

    fn display(self) -> &'static str {
        match self {
            Self::CurrentUser => "HKCU",
            Self::LocalMachine => "HKLM",
        }
    }
}

#[derive(Clone, Copy, Debug, Eq, PartialEq, Ord, PartialOrd)]
pub enum InternetExplorerRegistryView {
    X64,
    X86,
}

impl InternetExplorerRegistryView {
    fn slug(self) -> &'static str {
        match self {
            Self::X64 => "x64",
            Self::X86 => "x86",
        }
    }
}

/// Minimal read-only registry surface needed for legacy Internet Explorer
/// add-on inventory. Implementations must treat absent keys or values as
/// empty results and reserve errors for unreadable or malformed stores.
pub trait InternetExplorerRegistryProvider {
    fn subkeys(
        &self,
        hive: InternetExplorerRegistryHive,
        view: InternetExplorerRegistryView,
        key_path: &str,
    ) -> Result<Vec<String>, String>;

    fn values(
        &self,
        hive: InternetExplorerRegistryHive,
        view: InternetExplorerRegistryView,
        key_path: &str,
    ) -> Result<Vec<(String, String)>, String>;

    fn string_value(
        &self,
        hive: InternetExplorerRegistryHive,
        view: InternetExplorerRegistryView,
        key_path: &str,
        value_name: &str,
    ) -> Result<Option<String>, String>;

    fn dword_value(
        &self,
        hive: InternetExplorerRegistryHive,
        view: InternetExplorerRegistryView,
        key_path: &str,
        value_name: &str,
    ) -> Result<Option<u32>, String>;
}

#[derive(Clone, Copy, Debug)]
enum InternetExplorerAddonKind {
    BrowserHelperObject,
    Toolbar,
    UrlSearchHook,
    ExplorerBar,
    Extension,
}

impl InternetExplorerAddonKind {
    fn slug(self) -> &'static str {
        match self {
            Self::BrowserHelperObject => "browser-helper-object",
            Self::Toolbar => "toolbar",
            Self::UrlSearchHook => "url-search-hook",
            Self::ExplorerBar => "explorer-bar",
            Self::Extension => "internet-explorer-extension",
        }
    }
}

#[derive(Clone, Copy, Debug)]
enum InternetExplorerEntryStyle {
    ClsidSubkeys,
    ClsidSubkeysAndValues,
    ExtensionSubkeys,
}

#[derive(Clone, Copy, Debug)]
struct InternetExplorerAddonLocation {
    kind: InternetExplorerAddonKind,
    key_path: &'static str,
    entry_style: InternetExplorerEntryStyle,
}

const IE_BHO_KEY: &str =
    r"Software\Microsoft\Windows\CurrentVersion\Explorer\Browser Helper Objects";
const IE_TOOLBAR_KEY: &str = r"Software\Microsoft\Internet Explorer\Toolbar";
const IE_URL_SEARCH_HOOKS_KEY: &str = r"Software\Microsoft\Internet Explorer\URLSearchHooks";
const IE_EXPLORER_BARS_KEY: &str = r"Software\Microsoft\Internet Explorer\Explorer Bars";
const IE_EXTENSIONS_KEY: &str = r"Software\Microsoft\Internet Explorer\Extensions";
const IE_EXT_SETTINGS_KEY: &str = r"Software\Microsoft\Windows\CurrentVersion\Ext\Settings";
const IE_POLICY_CLSID_KEY: &str = r"Software\Microsoft\Windows\CurrentVersion\Policies\Ext\CLSID";

const INTERNET_EXPLORER_ADDON_LOCATIONS: &[InternetExplorerAddonLocation] = &[
    InternetExplorerAddonLocation {
        kind: InternetExplorerAddonKind::BrowserHelperObject,
        key_path: IE_BHO_KEY,
        entry_style: InternetExplorerEntryStyle::ClsidSubkeys,
    },
    InternetExplorerAddonLocation {
        kind: InternetExplorerAddonKind::Toolbar,
        key_path: IE_TOOLBAR_KEY,
        entry_style: InternetExplorerEntryStyle::ClsidSubkeysAndValues,
    },
    InternetExplorerAddonLocation {
        kind: InternetExplorerAddonKind::UrlSearchHook,
        key_path: IE_URL_SEARCH_HOOKS_KEY,
        entry_style: InternetExplorerEntryStyle::ClsidSubkeysAndValues,
    },
    InternetExplorerAddonLocation {
        kind: InternetExplorerAddonKind::ExplorerBar,
        key_path: IE_EXPLORER_BARS_KEY,
        entry_style: InternetExplorerEntryStyle::ClsidSubkeys,
    },
    InternetExplorerAddonLocation {
        kind: InternetExplorerAddonKind::Extension,
        key_path: IE_EXTENSIONS_KEY,
        entry_style: InternetExplorerEntryStyle::ExtensionSubkeys,
    },
];

#[derive(Default)]
struct InternetExplorerAddonData {
    sources: std::collections::BTreeSet<String>,
    explicit_names: Vec<String>,
}

fn internet_explorer_inventory_profile() -> BrowserProfileRoot {
    BrowserProfileRoot {
        browser: BrowserKind::InternetExplorer,
        profile_id: "current-user".into(),
        profile_name: Some("Internet Explorer".into()),
        root: PathBuf::new(),
    }
}

fn internet_explorer_registry_display_path(
    hive: InternetExplorerRegistryHive,
    key_path: &str,
) -> PathBuf {
    PathBuf::from(format!(r"{}\{}", hive.display(), key_path))
}

fn internet_explorer_issue(
    profile: &BrowserProfileRoot,
    hive: InternetExplorerRegistryHive,
    key_path: &str,
    detail: impl Into<String>,
) -> BrowserInventoryIssue {
    BrowserInventoryIssue {
        profile_id: profile.profile_id.clone(),
        path: internet_explorer_registry_display_path(hive, key_path),
        detail: detail.into(),
    }
}

fn looks_like_ie_guid_candidate(value: &str) -> bool {
    let trimmed = value.trim();
    trimmed.starts_with('{') || trimmed.len() == 36
}

fn normalize_ie_guid(value: &str) -> Option<String> {
    let trimmed = value.trim();
    let inner = if let Some(inner) = trimmed
        .strip_prefix('{')
        .and_then(|value| value.strip_suffix('}'))
    {
        inner
    } else if trimmed.len() == 36 {
        trimmed
    } else {
        return None;
    };
    if inner.len() != 36 {
        return None;
    }
    let hyphen_positions = [8, 13, 18, 23];
    for (index, byte) in inner.bytes().enumerate() {
        if hyphen_positions.contains(&index) {
            if byte != b'-' {
                return None;
            }
        } else if !byte.is_ascii_hexdigit() {
            return None;
        }
    }
    Some(format!("{{{}}}", inner.to_ascii_uppercase()))
}

fn internet_explorer_source(
    kind: InternetExplorerAddonKind,
    hive: InternetExplorerRegistryHive,
    view: InternetExplorerRegistryView,
) -> String {
    format!("ie:{}:{}:{}", kind.slug(), hive.slug(), view.slug())
}

fn read_internet_explorer_string<P>(
    provider: &P,
    profile: &BrowserProfileRoot,
    report: &mut BrowserInventoryReport,
    hive: InternetExplorerRegistryHive,
    view: InternetExplorerRegistryView,
    key_path: &str,
    value_name: &str,
) -> Option<String>
where
    P: InternetExplorerRegistryProvider + ?Sized,
{
    match provider.string_value(hive, view, key_path, value_name) {
        Ok(value) => value
            .map(|value| value.trim().to_string())
            .filter(|value| !value.is_empty()),
        Err(error) => {
            report.issues.push(internet_explorer_issue(
                profile,
                hive,
                key_path,
                format!("Internet Explorer registry value {value_name:?} unavailable: {error}"),
            ));
            None
        }
    }
}

fn collect_internet_explorer_candidate<P>(
    provider: &P,
    candidates: &mut std::collections::BTreeMap<String, InternetExplorerAddonData>,
    report: &mut BrowserInventoryReport,
    hive: InternetExplorerRegistryHive,
    view: InternetExplorerRegistryView,
    location: &InternetExplorerAddonLocation,
    raw_id: &str,
) where
    P: InternetExplorerRegistryProvider + ?Sized,
{
    let strict = matches!(
        location.entry_style,
        InternetExplorerEntryStyle::ClsidSubkeys | InternetExplorerEntryStyle::ExtensionSubkeys
    );
    let Some(extension_id) = normalize_ie_guid(raw_id) else {
        if strict || looks_like_ie_guid_candidate(raw_id) {
            report.issues.push(internet_explorer_issue(
                &internet_explorer_inventory_profile(),
                hive,
                location.key_path,
                format!("Internet Explorer extension id {raw_id:?} is malformed"),
            ));
        }
        return;
    };
    let key_path = format!(r"{}\{}", location.key_path, raw_id);
    let data = candidates.entry(extension_id).or_default();
    data.sources
        .insert(internet_explorer_source(location.kind, hive, view));
    for value_name in ["", "ButtonText", "MenuText"] {
        if let Some(name) = read_internet_explorer_string(
            provider,
            &internet_explorer_inventory_profile(),
            report,
            hive,
            view,
            &key_path,
            value_name,
        ) && !data.explicit_names.contains(&name)
        {
            data.explicit_names.push(name);
        }
    }
}

fn internet_explorer_class_name<P>(
    provider: &P,
    report: &mut BrowserInventoryReport,
    profile: &BrowserProfileRoot,
    extension_id: &str,
) -> Option<String>
where
    P: InternetExplorerRegistryProvider + ?Sized,
{
    for hive in [
        InternetExplorerRegistryHive::CurrentUser,
        InternetExplorerRegistryHive::LocalMachine,
    ] {
        for view in [
            InternetExplorerRegistryView::X64,
            InternetExplorerRegistryView::X86,
        ] {
            let key_path = format!(r"Software\Classes\CLSID\{extension_id}");
            if let Some(name) =
                read_internet_explorer_string(provider, profile, report, hive, view, &key_path, "")
            {
                return Some(name);
            }
        }
    }
    None
}

fn internet_explorer_user_disabled<P>(
    provider: &P,
    report: &mut BrowserInventoryReport,
    profile: &BrowserProfileRoot,
    extension_id: &str,
) -> bool
where
    P: InternetExplorerRegistryProvider + ?Sized,
{
    let mut disabled = false;
    for view in [
        InternetExplorerRegistryView::X64,
        InternetExplorerRegistryView::X86,
    ] {
        let key_path = format!(r"{IE_EXT_SETTINGS_KEY}\{extension_id}");
        match provider.dword_value(
            InternetExplorerRegistryHive::CurrentUser,
            view,
            &key_path,
            "Flags",
        ) {
            Ok(Some(flags)) => disabled |= flags & 1 != 0,
            Ok(None) => {}
            Err(error) => report.issues.push(internet_explorer_issue(
                profile,
                InternetExplorerRegistryHive::CurrentUser,
                &key_path,
                format!("Internet Explorer enabled state unavailable: {error}"),
            )),
        }
    }
    disabled
}

fn internet_explorer_policy_state<P>(
    provider: &P,
    report: &mut BrowserInventoryReport,
    profile: &BrowserProfileRoot,
    extension_id: &str,
) -> (bool, bool)
where
    P: InternetExplorerRegistryProvider + ?Sized,
{
    let mut managed = false;
    let mut disallowed = false;
    for hive in [
        InternetExplorerRegistryHive::CurrentUser,
        InternetExplorerRegistryHive::LocalMachine,
    ] {
        for view in [
            InternetExplorerRegistryView::X64,
            InternetExplorerRegistryView::X86,
        ] {
            match provider.string_value(hive, view, IE_POLICY_CLSID_KEY, extension_id) {
                Ok(Some(value)) => {
                    managed = true;
                    match value.trim() {
                        "0" => disallowed = true,
                        "1" => {}
                        other => report.issues.push(internet_explorer_issue(
                            profile,
                            hive,
                            IE_POLICY_CLSID_KEY,
                            format!(
                                "Internet Explorer policy value for {extension_id} is malformed: {other:?}"
                            ),
                        )),
                    }
                }
                Ok(None) => {}
                Err(error) => report.issues.push(internet_explorer_issue(
                    profile,
                    hive,
                    IE_POLICY_CLSID_KEY,
                    format!("Internet Explorer policy state unavailable: {error}"),
                )),
            }
        }
    }
    (managed, disallowed)
}

/// Inventory legacy Internet Explorer COM-backed add-ons from the narrow
/// registry locations documented for Browser Helper Objects, toolbars, URL
/// search hooks, Explorer Bars, and IE command extensions. The provider is
/// responsible for mapping these logical hive/view requests onto Windows.
pub fn inventory_internet_explorer_addons<P>(provider: &P) -> BrowserInventoryReport
where
    P: InternetExplorerRegistryProvider + ?Sized,
{
    let profile = internet_explorer_inventory_profile();
    let mut report = BrowserInventoryReport::default();
    let mut candidates = std::collections::BTreeMap::<String, InternetExplorerAddonData>::new();

    for hive in [
        InternetExplorerRegistryHive::CurrentUser,
        InternetExplorerRegistryHive::LocalMachine,
    ] {
        for view in [
            InternetExplorerRegistryView::X64,
            InternetExplorerRegistryView::X86,
        ] {
            for location in INTERNET_EXPLORER_ADDON_LOCATIONS {
                match provider.subkeys(hive, view, location.key_path) {
                    Ok(subkeys) => {
                        for subkey in subkeys {
                            collect_internet_explorer_candidate(
                                provider,
                                &mut candidates,
                                &mut report,
                                hive,
                                view,
                                location,
                                &subkey,
                            );
                        }
                    }
                    Err(error) => report.issues.push(internet_explorer_issue(
                        &profile,
                        hive,
                        location.key_path,
                        format!("Internet Explorer extension registry key unavailable: {error}"),
                    )),
                }
                if matches!(
                    location.entry_style,
                    InternetExplorerEntryStyle::ClsidSubkeysAndValues
                ) {
                    match provider.values(hive, view, location.key_path) {
                        Ok(values) => {
                            for (value_name, _) in values {
                                collect_internet_explorer_candidate(
                                    provider,
                                    &mut candidates,
                                    &mut report,
                                    hive,
                                    view,
                                    location,
                                    &value_name,
                                );
                            }
                        }
                        Err(error) => report.issues.push(internet_explorer_issue(
                            &profile,
                            hive,
                            location.key_path,
                            format!(
                                "Internet Explorer extension registry values unavailable: {error}"
                            ),
                        )),
                    }
                }
            }
        }
    }

    for (extension_id, data) in candidates {
        let name = data.explicit_names.first().cloned().or_else(|| {
            internet_explorer_class_name(provider, &mut report, &profile, &extension_id)
        });
        let user_disabled =
            internet_explorer_user_disabled(provider, &mut report, &profile, &extension_id);
        let (managed_or_policy, policy_disallowed) =
            internet_explorer_policy_state(provider, &mut report, &profile, &extension_id);
        report.extensions.push(extension(
            &profile,
            &extension_id,
            ExtensionMetadata {
                name,
                version: None,
                enabled: !user_disabled && !policy_disallowed,
                managed_or_policy,
                install_location: Some(data.sources.iter().cloned().collect::<Vec<_>>().join(";")),
                path: None,
            },
        ));
    }
    report.sort();
    report
}

#[derive(Clone, Debug, Eq, PartialEq, Serialize)]
pub struct FirefoxExtensionRemovalPlan {
    pub extension_id: String,
    pub removed_entry: serde_json::Value,
    pub updated_extensions_json: String,
    pub remaining_extension_ids: Vec<String>,
    pub addon_count_before: usize,
}

pub fn removable_firefox_location(location: Option<&str>) -> bool {
    matches!(location, Some("app-profile"))
}

pub fn plan_firefox_extension_removal(
    extensions_json_text: &str,
    extension_id: &str,
) -> Result<FirefoxExtensionRemovalPlan, String> {
    if extension_id.is_empty()
        || extension_id.len() > 256
        || extension_id
            .chars()
            .any(|c| c.is_control() || matches!(c, '/' | '\\'))
    {
        return Err(
            "extension id is empty, too long, or contains control/separator characters".into(),
        );
    }
    let mut json: serde_json::Value = serde_json::from_str(extensions_json_text)
        .map_err(|error| format!("extensions.json is malformed: {error}"))?;
    let addons = json
        .get_mut("addons")
        .and_then(serde_json::Value::as_array_mut)
        .ok_or_else(|| "extensions.json has no addons array".to_string())?;
    let addon_count_before = addons.len();
    let matches = addons
        .iter()
        .filter(|addon| addon.get("id").and_then(serde_json::Value::as_str) == Some(extension_id))
        .count();
    if matches != 1 {
        return Err(format!(
            "extension id must resolve to exactly one extensions.json entry, found {matches}"
        ));
    }
    let index = addons
        .iter()
        .position(|addon| addon.get("id").and_then(serde_json::Value::as_str) == Some(extension_id))
        .expect("count checked above");
    let entry = addons[index].clone();
    let location = entry.get("location").and_then(serde_json::Value::as_str);
    if !removable_firefox_location(location) {
        return Err(format!(
            "extension {extension_id} location {:?} is not a profile-owned install; removal refused",
            location
        ));
    }
    if entry.get("type").and_then(serde_json::Value::as_str) != Some("extension") {
        return Err(format!(
            "extensions.json entry {extension_id} is not a regular extension type; removal refused"
        ));
    }
    let removed_entry = addons.remove(index);
    let remaining_extension_ids = addons
        .iter()
        .filter_map(|addon| {
            addon
                .get("id")
                .and_then(serde_json::Value::as_str)
                .map(str::to_string)
        })
        .collect();
    let updated_extensions_json = serde_json::to_string_pretty(&json)
        .map_err(|error| format!("failed to serialize updated extensions.json: {error}"))?;
    Ok(FirefoxExtensionRemovalPlan {
        extension_id: extension_id.to_string(),
        removed_entry,
        updated_extensions_json,
        remaining_extension_ids,
        addon_count_before,
    })
}

pub fn verify_firefox_extension_removal(
    updated_extensions_json_text: &str,
    extension_id: &str,
    expected_remaining_ids: &[String],
) -> Result<(), String> {
    let json: serde_json::Value = serde_json::from_str(updated_extensions_json_text)
        .map_err(|error| format!("updated extensions.json is malformed: {error}"))?;
    let ids = json
        .get("addons")
        .and_then(serde_json::Value::as_array)
        .map(|addons| {
            addons
                .iter()
                .filter_map(|addon| {
                    addon
                        .get("id")
                        .and_then(serde_json::Value::as_str)
                        .map(str::to_string)
                })
                .collect::<Vec<_>>()
        })
        .ok_or_else(|| "updated extensions.json has no addons array".to_string())?;
    if ids.iter().any(|id| id == extension_id) {
        return Err(format!(
            "extension {extension_id} is still present after removal"
        ));
    }
    let mut actual = ids.clone();
    let mut expected = expected_remaining_ids.to_vec();
    actual.sort();
    expected.sort();
    if actual != expected {
        return Err(
            "other extensions changed during removal verification; refusing to claim success"
                .into(),
        );
    }
    Ok(())
}

pub fn firefox_extension_payload_candidates(
    profile_root: &Path,
    extension_id: &str,
) -> Vec<PathBuf> {
    let extensions_dir = profile_root.join("extensions");
    vec![
        extensions_dir.join(format!("{extension_id}.xpi")),
        extensions_dir.join(extension_id),
    ]
}

#[cfg(test)]
mod tests {
    #[test]
    fn firefox_removal_planning_removes_exactly_one_profile_extension() {
        let fixture = serde_json::json!({
            "schemaVersion": 35,
            "addons": [
                {"id":"keep@example.com","type":"extension","location":"app-profile","active":true},
                {"id":"remove@example.com","type":"extension","location":"app-profile","active":true},
                {"id":"system@example.com","type":"extension","location":"app-system-defaults","active":true}
            ]
        })
        .to_string();
        let plan = plan_firefox_extension_removal(&fixture, "remove@example.com").unwrap();
        assert_eq!(plan.addon_count_before, 3);
        assert!(!plan.updated_extensions_json.contains("remove@example.com"));
        assert!(plan.updated_extensions_json.contains("keep@example.com"));
        verify_firefox_extension_removal(
            &plan.updated_extensions_json,
            "remove@example.com",
            &plan.remaining_extension_ids,
        )
        .unwrap();
        assert!(plan_firefox_extension_removal(&fixture, "missing@example.com").is_err());
        let system_only = serde_json::json!({"addons":[{"id":"system@example.com","type":"extension","location":"app-system-defaults"}]}).to_string();
        let refused = plan_firefox_extension_removal(&system_only, "system@example.com");
        assert!(refused.unwrap_err().contains("not a profile-owned install"));
        assert!(plan_firefox_extension_removal("not json", "x@example.com").is_err());
        assert!(plan_firefox_extension_removal(&fixture, "bad/../id").is_err());
        let tampered = plan
            .updated_extensions_json
            .replace("keep@example.com", "swapped@example.com");
        assert!(
            verify_firefox_extension_removal(
                &tampered,
                "remove@example.com",
                &plan.remaining_extension_ids
            )
            .is_err()
        );
        let still_present = fixture.clone();
        assert!(
            verify_firefox_extension_removal(
                &still_present,
                "remove@example.com",
                &plan.remaining_extension_ids
            )
            .is_err()
        );
    }

    use super::*;

    fn chromium_root(root: &Path, profile_id: &str) -> BrowserProfileRoot {
        BrowserProfileRoot {
            browser: BrowserKind::Chrome,
            profile_id: profile_id.into(),
            profile_name: Some("Same Name".into()),
            root: root.to_path_buf(),
        }
    }

    fn write_chromium_preferences(root: &Path, extension_id: &str, extension_name: &str) {
        std::fs::create_dir_all(root).unwrap();
        let mut settings = serde_json::Map::new();
        settings.insert(
            extension_id.into(),
            serde_json::json!({
                "state": 1,
                "location": 1,
                "manifest": {"name": extension_name, "version": "1.0"}
            }),
        );
        std::fs::write(
            root.join("Preferences"),
            serde_json::json!({
                "profile": {"name": "Same Name"},
                "extensions": {"settings": settings}
            })
            .to_string(),
        )
        .unwrap();
    }

    fn write_firefox_extensions(root: &Path, extension_id: &str, extension_name: &str) {
        std::fs::create_dir_all(root).unwrap();
        std::fs::write(
            root.join("extensions.json"),
            serde_json::json!({
                "addons": [{
                    "id": extension_id,
                    "type": "extension",
                    "active": true,
                    "location": "app-profile",
                    "version": "1.0",
                    "defaultLocale": {"name": extension_name}
                }]
            })
            .to_string(),
        )
        .unwrap();
    }

    fn browser_kind_counts(report: &BrowserInventoryReport) -> Vec<(BrowserKind, usize)> {
        let mut counts = report
            .extensions
            .iter()
            .fold(
                std::collections::BTreeMap::<BrowserKind, usize>::new(),
                |mut counts, extension| {
                    *counts.entry(extension.browser.clone()).or_default() += 1;
                    counts
                },
            )
            .into_iter()
            .collect::<Vec<_>>();
        counts.sort();
        counts
    }

    #[derive(Clone, Debug)]
    enum MemoryIeValue {
        String(String),
        Dword(u32),
    }

    type MemoryIeKey = (
        InternetExplorerRegistryHive,
        InternetExplorerRegistryView,
        String,
    );

    #[derive(Default)]
    struct MemoryIeRegistry {
        subkeys: std::collections::BTreeMap<MemoryIeKey, std::collections::BTreeSet<String>>,
        values: std::collections::BTreeMap<(MemoryIeKey, String), MemoryIeValue>,
        error_keys: std::collections::BTreeSet<MemoryIeKey>,
    }

    impl MemoryIeRegistry {
        fn key(
            hive: InternetExplorerRegistryHive,
            view: InternetExplorerRegistryView,
            key_path: &str,
        ) -> MemoryIeKey {
            (hive, view, key_path.to_string())
        }

        fn add_subkey(
            &mut self,
            hive: InternetExplorerRegistryHive,
            view: InternetExplorerRegistryView,
            key_path: &str,
            subkey: &str,
        ) {
            self.subkeys
                .entry(Self::key(hive, view, key_path))
                .or_default()
                .insert(subkey.to_string());
        }

        fn add_string(
            &mut self,
            hive: InternetExplorerRegistryHive,
            view: InternetExplorerRegistryView,
            key_path: &str,
            value_name: &str,
            value: &str,
        ) {
            self.values.insert(
                (Self::key(hive, view, key_path), value_name.to_string()),
                MemoryIeValue::String(value.to_string()),
            );
        }

        fn add_dword(
            &mut self,
            hive: InternetExplorerRegistryHive,
            view: InternetExplorerRegistryView,
            key_path: &str,
            value_name: &str,
            value: u32,
        ) {
            self.values.insert(
                (Self::key(hive, view, key_path), value_name.to_string()),
                MemoryIeValue::Dword(value),
            );
        }

        fn add_error_key(
            &mut self,
            hive: InternetExplorerRegistryHive,
            view: InternetExplorerRegistryView,
            key_path: &str,
        ) {
            self.error_keys.insert(Self::key(hive, view, key_path));
        }

        fn check_key(
            &self,
            hive: InternetExplorerRegistryHive,
            view: InternetExplorerRegistryView,
            key_path: &str,
        ) -> Result<(), String> {
            if self.error_keys.contains(&Self::key(hive, view, key_path)) {
                Err("synthetic locked registry key".into())
            } else {
                Ok(())
            }
        }
    }

    impl InternetExplorerRegistryProvider for MemoryIeRegistry {
        fn subkeys(
            &self,
            hive: InternetExplorerRegistryHive,
            view: InternetExplorerRegistryView,
            key_path: &str,
        ) -> Result<Vec<String>, String> {
            self.check_key(hive, view, key_path)?;
            Ok(self
                .subkeys
                .get(&Self::key(hive, view, key_path))
                .map(|keys| keys.iter().cloned().collect())
                .unwrap_or_default())
        }

        fn values(
            &self,
            hive: InternetExplorerRegistryHive,
            view: InternetExplorerRegistryView,
            key_path: &str,
        ) -> Result<Vec<(String, String)>, String> {
            self.check_key(hive, view, key_path)?;
            let key = Self::key(hive, view, key_path);
            Ok(self
                .values
                .iter()
                .filter(|((value_key, _), _)| value_key == &key)
                .map(|((_, value_name), value)| {
                    let value = match value {
                        MemoryIeValue::String(value) => value.clone(),
                        MemoryIeValue::Dword(value) => value.to_string(),
                    };
                    (value_name.clone(), value)
                })
                .collect())
        }

        fn string_value(
            &self,
            hive: InternetExplorerRegistryHive,
            view: InternetExplorerRegistryView,
            key_path: &str,
            value_name: &str,
        ) -> Result<Option<String>, String> {
            self.check_key(hive, view, key_path)?;
            match self
                .values
                .get(&(Self::key(hive, view, key_path), value_name.to_string()))
            {
                Some(MemoryIeValue::String(value)) => Ok(Some(value.clone())),
                Some(MemoryIeValue::Dword(_)) => Err("registry value is not a string".into()),
                None => Ok(None),
            }
        }

        fn dword_value(
            &self,
            hive: InternetExplorerRegistryHive,
            view: InternetExplorerRegistryView,
            key_path: &str,
            value_name: &str,
        ) -> Result<Option<u32>, String> {
            self.check_key(hive, view, key_path)?;
            match self
                .values
                .get(&(Self::key(hive, view, key_path), value_name.to_string()))
            {
                Some(MemoryIeValue::Dword(value)) => Ok(Some(*value)),
                Some(MemoryIeValue::String(_)) => Err("registry value is not a dword".into()),
                None => Ok(None),
            }
        }
    }

    struct RecordingIeRegistry<'a> {
        inner: &'a MemoryIeRegistry,
        key_paths: std::cell::RefCell<Vec<String>>,
    }

    impl InternetExplorerRegistryProvider for RecordingIeRegistry<'_> {
        fn subkeys(
            &self,
            hive: InternetExplorerRegistryHive,
            view: InternetExplorerRegistryView,
            key_path: &str,
        ) -> Result<Vec<String>, String> {
            self.key_paths.borrow_mut().push(key_path.to_string());
            self.inner.subkeys(hive, view, key_path)
        }

        fn values(
            &self,
            hive: InternetExplorerRegistryHive,
            view: InternetExplorerRegistryView,
            key_path: &str,
        ) -> Result<Vec<(String, String)>, String> {
            self.key_paths.borrow_mut().push(key_path.to_string());
            self.inner.values(hive, view, key_path)
        }

        fn string_value(
            &self,
            hive: InternetExplorerRegistryHive,
            view: InternetExplorerRegistryView,
            key_path: &str,
            value_name: &str,
        ) -> Result<Option<String>, String> {
            self.key_paths.borrow_mut().push(key_path.to_string());
            self.inner.string_value(hive, view, key_path, value_name)
        }

        fn dword_value(
            &self,
            hive: InternetExplorerRegistryHive,
            view: InternetExplorerRegistryView,
            key_path: &str,
            value_name: &str,
        ) -> Result<Option<u32>, String> {
            self.key_paths.borrow_mut().push(key_path.to_string());
            self.inner.dword_value(hive, view, key_path, value_name)
        }
    }

    #[test]
    fn chromium_and_firefox_profile_discovery_is_deterministic() {
        let temp = tempfile::tempdir().unwrap();
        let user_data = temp.path().join("User Data");
        for profile in ["Default", "Profile 2", "Profile 1"] {
            let root = user_data.join(profile);
            std::fs::create_dir_all(&root).unwrap();
            std::fs::write(
                root.join("Preferences"),
                serde_json::json!({"profile":{"name":"Same Name"}}).to_string(),
            )
            .unwrap();
        }
        std::fs::create_dir_all(user_data.join("System Profile")).unwrap();
        let roots = discover_chromium_profile_roots(BrowserKind::Chrome, &user_data);
        let ids = roots
            .iter()
            .map(|root| root.profile_id.as_str())
            .collect::<Vec<_>>();
        assert_eq!(ids, vec!["Default", "Profile 1", "Profile 2"]);
        assert!(roots.iter().all(|root| {
            root.profile_name.as_deref() == Some("Same Name") && root.browser == BrowserKind::Chrome
        }));

        let firefox_profiles = temp.path().join("Firefox Profiles");
        std::fs::create_dir_all(firefox_profiles.join("b.default")).unwrap();
        std::fs::create_dir_all(firefox_profiles.join("a.default")).unwrap();
        let roots = discover_firefox_profile_roots(&firefox_profiles);
        let ids = roots
            .iter()
            .map(|root| root.profile_id.as_str())
            .collect::<Vec<_>>();
        assert_eq!(ids, vec!["a.default", "b.default"]);
    }

    #[test]
    fn chromium_inventory_resolves_localized_names_and_preserves_profile_identity() {
        let temp = tempfile::tempdir().unwrap();
        let first_root = temp.path().join("Profile 1");
        let second_root = temp.path().join("Profile 2");
        for root in [&first_root, &second_root] {
            let extension_root = root.join("Extensions").join("id-one").join("1.0");
            std::fs::create_dir_all(extension_root.join("_locales").join("en")).unwrap();
            std::fs::write(
                extension_root
                    .join("_locales")
                    .join("en")
                    .join("messages.json"),
                r#"{"extName":{"message":"Localized Fixture"}}"#,
            )
            .unwrap();
            std::fs::write(
                root.join("Secure Preferences"),
                serde_json::json!({
                    "extensions": {"settings": {
                        "id-one": {
                            "state": 1,
                            "path": "id-one/1.0",
                            "location": 1,
                            "manifest": {"name":"__MSG_extName@@","version":"1.0","default_locale":"en"}
                        },
                        "policy-id": {
                            "state": 1,
                            "path": "policy-id/1.0",
                            "location": 5,
                            "manifest": {"name":"Policy Fixture","version":"2.0"}
                        },
                        "disabled-id": {
                            "state": 0,
                            "path": "disabled-id/1.0",
                            "location": 1,
                            "manifest": {"name":"Disabled Fixture","version":"3.0"}
                        }
                    }}
                })
                .to_string(),
            )
            .unwrap();
        }
        let report = inventory_browser_profiles(&[
            chromium_root(&first_root, "profile-a"),
            chromium_root(&second_root, "profile-b"),
        ]);
        assert!(report.issues.is_empty(), "{:?}", report.issues);
        let ids = report
            .extensions
            .iter()
            .map(|extension| extension.stable_id.clone())
            .collect::<Vec<_>>();
        assert!(ids.contains(&"chrome|profile-a|id-one".into()));
        assert!(ids.contains(&"chrome|profile-b|id-one".into()));
        let localized = report
            .extensions
            .iter()
            .find(|extension| extension.stable_id == "chrome|profile-a|id-one")
            .unwrap();
        assert_eq!(localized.name.as_deref(), Some("Localized Fixture"));
        assert!(localized.enabled);
        assert!(!localized.managed_or_policy);
        let policy = report
            .extensions
            .iter()
            .find(|extension| extension.extension_id == "policy-id")
            .unwrap();
        assert!(policy.managed_or_policy);
        let disabled = report
            .extensions
            .iter()
            .find(|extension| extension.extension_id == "disabled-id")
            .unwrap();
        assert!(!disabled.enabled);
    }

    #[test]
    fn malformed_chromium_preferences_are_reported_without_guessing() {
        let temp = tempfile::tempdir().unwrap();
        let root = temp.path().join("Default");
        std::fs::create_dir_all(&root).unwrap();
        std::fs::write(root.join("Secure Preferences"), "{not json").unwrap();
        let report = inventory_browser_profiles(&[chromium_root(&root, "default")]);
        assert!(report.extensions.is_empty());
        assert!(
            report
                .issues
                .iter()
                .any(|issue| issue.detail.contains("malformed"))
        );
    }

    #[test]
    fn chromium_traversal_extension_paths_are_not_exposed_as_scan_paths() {
        let temp = tempfile::tempdir().unwrap();
        let root = temp.path().join("Default");
        std::fs::create_dir_all(&root).unwrap();
        std::fs::write(
            root.join("Secure Preferences"),
            serde_json::json!({
                "extensions": {"settings": {
                    "bad-path": {
                        "state": 1,
                        "path": "../outside",
                        "location": 1,
                        "manifest": {"name":"Bad Path","version":"1.0"}
                    }
                }}
            })
            .to_string(),
        )
        .unwrap();
        let report = inventory_browser_profiles(&[chromium_root(&root, "default")]);
        assert_eq!(report.extensions.len(), 1);
        assert_eq!(report.extensions[0].path, None);
    }

    #[test]
    fn firefox_inventory_preserves_disabled_and_system_state() {
        let temp = tempfile::tempdir().unwrap();
        let root = temp.path().join("abc.default-release");
        std::fs::create_dir_all(&root).unwrap();
        std::fs::write(
            root.join("extensions.json"),
            serde_json::json!({
                "addons": [
                    {
                        "id": "fixture@example.invalid",
                        "type": "extension",
                        "active": false,
                        "userDisabled": true,
                        "isSystem": false,
                        "location": "app-profile",
                        "version": "4.0",
                        "defaultLocale": {"name":"Firefox Fixture"}
                    },
                    {
                        "id": "system@example.invalid",
                        "type": "extension",
                        "active": true,
                        "isSystem": true,
                        "defaultLocale": {"name":"System Fixture","version":"1.0"}
                    },
                    {"type": "theme", "id": "ignored@example.invalid"}
                ]
            })
            .to_string(),
        )
        .unwrap();
        let report = inventory_browser_profiles(&[BrowserProfileRoot {
            browser: BrowserKind::Firefox,
            profile_id: "firefox-default".into(),
            profile_name: Some("Same Name".into()),
            root,
        }]);
        assert!(report.issues.is_empty(), "{:?}", report.issues);
        assert_eq!(report.extensions.len(), 2);
        let fixture = report
            .extensions
            .iter()
            .find(|extension| extension.extension_id == "fixture@example.invalid")
            .unwrap();
        assert!(!fixture.enabled);
        assert_eq!(fixture.name.as_deref(), Some("Firefox Fixture"));
        let system = report
            .extensions
            .iter()
            .find(|extension| extension.extension_id == "system@example.invalid")
            .unwrap();
        assert!(system.managed_or_policy);
    }

    #[test]
    fn browser_discovery_covers_chromium_edge_opera_firefox_and_missing_browsers() {
        let temp = tempfile::tempdir().unwrap();
        let local = temp.path().join("local-app-data");
        let roaming = temp.path().join("roaming-app-data");
        std::fs::create_dir_all(&local).unwrap();
        std::fs::create_dir_all(&roaming).unwrap();
        assert!(
            discover_browser_profile_roots(Some(&local), Some(&roaming)).is_empty(),
            "missing browsers must be absent rather than synthetic empty profiles"
        );

        let chrome = local
            .join("Google")
            .join("Chrome")
            .join("User Data")
            .join("Default");
        let edge = local
            .join("Microsoft")
            .join("Edge")
            .join("User Data")
            .join("Profile 1");
        let opera = roaming.join("Opera Software").join("Opera Stable");
        let firefox = roaming
            .join("Mozilla")
            .join("Firefox")
            .join("Profiles")
            .join("fx.default");
        write_chromium_preferences(&chrome, "chrome-fixture", "Chrome Fixture");
        write_chromium_preferences(&edge, "edge-fixture", "Edge Fixture");
        write_chromium_preferences(&opera, "opera-fixture", "Opera Fixture");
        write_firefox_extensions(&firefox, "firefox@example.invalid", "Firefox Fixture");

        let roots = discover_browser_profile_roots(Some(&local), Some(&roaming));
        let discovered = roots
            .iter()
            .map(|root| (root.browser.clone(), root.profile_id.as_str()))
            .collect::<Vec<_>>();
        assert_eq!(
            discovered,
            vec![
                (BrowserKind::Chrome, "Default"),
                (BrowserKind::Edge, "Profile 1"),
                (BrowserKind::Opera, "opera-stable"),
                (BrowserKind::Firefox, "fx.default"),
            ]
        );

        let report = inventory_browser_profiles(&roots);
        assert!(report.issues.is_empty(), "{:?}", report.issues);
        assert_eq!(
            browser_kind_counts(&report),
            vec![
                (BrowserKind::Chrome, 1),
                (BrowserKind::Edge, 1),
                (BrowserKind::Opera, 1),
                (BrowserKind::Firefox, 1),
            ]
        );
        for stable_id in [
            "chrome|Default|chrome-fixture",
            "edge|Profile 1|edge-fixture",
            "opera|opera-stable|opera-fixture",
            "firefox|fx.default|firefox@example.invalid",
        ] {
            assert!(
                report
                    .extensions
                    .iter()
                    .any(|extension| extension.stable_id == stable_id),
                "missing {stable_id} in {:?}",
                report.extensions
            );
        }
    }

    #[test]
    fn same_named_chromium_profiles_remain_separate_by_id_and_directory() {
        let temp = tempfile::tempdir().unwrap();
        let user_data = temp.path().join("Google").join("Chrome").join("User Data");
        let default = user_data.join("Default");
        let profile_one = user_data.join("Profile 1");
        write_chromium_preferences(&default, "shared-extension", "First Fixture");
        write_chromium_preferences(&profile_one, "shared-extension", "Second Fixture");

        let roots = discover_chromium_profile_roots(BrowserKind::Chrome, &user_data);
        assert_eq!(roots.len(), 2);
        assert_eq!(roots[0].profile_id, "Default");
        assert_eq!(roots[1].profile_id, "Profile 1");
        assert_ne!(roots[0].root, roots[1].root);
        assert!(
            roots
                .iter()
                .all(|root| root.profile_name.as_deref() == Some("Same Name"))
        );

        let report = inventory_browser_profiles(&roots);
        assert!(report.issues.is_empty(), "{:?}", report.issues);
        assert_eq!(report.extensions.len(), 2);
        let first = report
            .extensions
            .iter()
            .find(|extension| extension.stable_id == "chrome|Default|shared-extension")
            .unwrap();
        let second = report
            .extensions
            .iter()
            .find(|extension| extension.stable_id == "chrome|Profile 1|shared-extension")
            .unwrap();
        assert_eq!(first.profile_name, second.profile_name);
        assert_ne!(first.profile_id, second.profile_id);
        assert_eq!(first.name.as_deref(), Some("First Fixture"));
        assert_eq!(second.name.as_deref(), Some("Second Fixture"));
    }

    #[test]
    fn locked_chromium_and_firefox_stores_fail_clearly_without_false_data() {
        let temp = tempfile::tempdir().unwrap();
        let chromium = temp.path().join("Default");
        let firefox = temp.path().join("fx.default");
        write_chromium_preferences(&chromium, "locked-chromium", "Locked Chromium");
        write_firefox_extensions(&firefox, "locked@example.invalid", "Locked Firefox");
        let roots = vec![
            chromium_root(&chromium, "default"),
            BrowserProfileRoot {
                browser: BrowserKind::Firefox,
                profile_id: "fx.default".into(),
                profile_name: Some("Same Name".into()),
                root: firefox,
            },
        ];
        let report = inventory_browser_profiles_with_metadata_reader(&roots, &|_: &Path| {
            Err(std::io::Error::new(
                std::io::ErrorKind::PermissionDenied,
                "synthetic locked store",
            ))
        });
        assert!(
            report.extensions.is_empty(),
            "locked stores must not yield guessed extension data: {:?}",
            report.extensions
        );
        assert!(
            report.issues.iter().any(|issue| {
                issue.path.ends_with("Preferences")
                    && issue.detail.contains("access denied or locked")
            }),
            "{:?}",
            report.issues
        );
        assert!(
            report.issues.iter().any(|issue| {
                issue.path.ends_with("extensions.json")
                    && issue.detail.contains("access denied or locked")
            }),
            "{:?}",
            report.issues
        );
    }

    #[cfg(windows)]
    struct ExclusiveFileLock(windows_sys::Win32::Foundation::HANDLE);

    #[cfg(windows)]
    impl Drop for ExclusiveFileLock {
        fn drop(&mut self) {
            // SAFETY: the handle was returned by CreateFileW in
            // lock_file_exclusively, is owned by this guard, and is closed
            // exactly once here.
            unsafe {
                let _ = windows_sys::Win32::Foundation::CloseHandle(self.0);
            }
        }
    }

    #[cfg(windows)]
    fn lock_file_exclusively(path: &Path) -> ExclusiveFileLock {
        use std::os::windows::ffi::OsStrExt as _;
        use windows_sys::Win32::Foundation::INVALID_HANDLE_VALUE;
        use windows_sys::Win32::Storage::FileSystem::{
            CreateFileW, FILE_ATTRIBUTE_NORMAL, FILE_GENERIC_READ, FILE_GENERIC_WRITE,
            OPEN_EXISTING,
        };

        let wide = path
            .as_os_str()
            .encode_wide()
            .chain(std::iter::once(0))
            .collect::<Vec<_>>();
        // SAFETY: `wide` is a null-terminated UTF-16 buffer that outlives the
        // call. Optional pointer parameters are null and no template handle is
        // used. The returned handle is checked before being wrapped in the
        // owning guard.
        let handle = unsafe {
            CreateFileW(
                wide.as_ptr(),
                FILE_GENERIC_READ | FILE_GENERIC_WRITE,
                0,
                std::ptr::null(),
                OPEN_EXISTING,
                FILE_ATTRIBUTE_NORMAL,
                std::ptr::null_mut(),
            )
        };
        assert_ne!(handle, INVALID_HANDLE_VALUE);
        ExclusiveFileLock(handle)
    }

    #[cfg(windows)]
    #[test]
    fn os_locked_chromium_and_firefox_stores_fail_clearly_without_false_data() {
        let temp = tempfile::tempdir().unwrap();
        let chromium = temp.path().join("Default");
        let firefox = temp.path().join("fx.default");
        write_chromium_preferences(&chromium, "locked-chromium", "Locked Chromium");
        write_firefox_extensions(&firefox, "locked@example.invalid", "Locked Firefox");
        let preferences = chromium.join("Preferences");
        let firefox_store = firefox.join("extensions.json");
        let _preferences_lock = lock_file_exclusively(&preferences);
        let _firefox_lock = lock_file_exclusively(&firefox_store);

        let report = inventory_browser_profiles(&[
            chromium_root(&chromium, "default"),
            BrowserProfileRoot {
                browser: BrowserKind::Firefox,
                profile_id: "fx.default".into(),
                profile_name: Some("Same Name".into()),
                root: firefox,
            },
        ]);
        assert!(report.extensions.is_empty(), "{:?}", report.extensions);
        assert!(
            report.issues.iter().any(|issue| {
                issue.path.ends_with("Preferences")
                    && issue.detail.contains("access denied or locked")
            }),
            "{:?}",
            report.issues
        );
        assert!(
            report.issues.iter().any(|issue| {
                issue.path.ends_with("extensions.json")
                    && issue.detail.contains("access denied or locked")
            }),
            "{:?}",
            report.issues
        );
    }

    #[test]
    fn malformed_chromium_manifest_is_reported_without_dropping_valid_entries() {
        let temp = tempfile::tempdir().unwrap();
        let root = temp.path().join("Default");
        let bad_manifest_root = root.join("Extensions").join("bad-manifest").join("1.0");
        std::fs::create_dir_all(&bad_manifest_root).unwrap();
        std::fs::write(bad_manifest_root.join("manifest.json"), "{not json").unwrap();
        std::fs::write(
            root.join("Secure Preferences"),
            serde_json::json!({
                "extensions": {"settings": {
                    "bad-manifest": {
                        "state": 1,
                        "path": "bad-manifest/1.0",
                        "location": 1
                    },
                    "good-entry": {
                        "state": 1,
                        "location": 1,
                        "manifest": {"name":"Good Fixture","version":"2.0"}
                    }
                }}
            })
            .to_string(),
        )
        .unwrap();

        let report = inventory_browser_profiles(&[chromium_root(&root, "default")]);
        assert_eq!(report.extensions.len(), 2);
        let bad = report
            .extensions
            .iter()
            .find(|extension| extension.extension_id == "bad-manifest")
            .unwrap();
        assert_eq!(bad.name, None);
        assert_eq!(bad.version, None);
        let good = report
            .extensions
            .iter()
            .find(|extension| extension.extension_id == "good-entry")
            .unwrap();
        assert_eq!(good.name.as_deref(), Some("Good Fixture"));
        assert!(
            report
                .issues
                .iter()
                .any(|issue| issue.detail.contains("extension manifest malformed")),
            "{:?}",
            report.issues
        );
    }

    #[test]
    fn malformed_chromium_locale_messages_are_reported_without_panicking() {
        let temp = tempfile::tempdir().unwrap();
        let root = temp.path().join("Default");
        let extension_root = root.join("Extensions").join("localized").join("1.0");
        std::fs::create_dir_all(extension_root.join("_locales").join("en")).unwrap();
        std::fs::write(
            extension_root
                .join("_locales")
                .join("en")
                .join("messages.json"),
            "{not json",
        )
        .unwrap();
        std::fs::write(
            root.join("Preferences"),
            serde_json::json!({
                "extensions": {"settings": {
                    "localized": {
                        "state": 1,
                        "path": "localized/1.0",
                        "location": 1,
                        "manifest": {
                            "name":"__MSG_extName@@",
                            "version":"1.0",
                            "default_locale":"en"
                        }
                    }
                }}
            })
            .to_string(),
        )
        .unwrap();

        let report = inventory_browser_profiles(&[chromium_root(&root, "default")]);
        assert_eq!(report.extensions.len(), 1);
        assert_eq!(
            report.extensions[0].name.as_deref(),
            Some("__MSG_extName@@")
        );
        assert!(
            report.issues.iter().any(|issue| {
                issue.path.ends_with("messages.json")
                    && issue.detail.contains("extension locale messages malformed")
            }),
            "{:?}",
            report.issues
        );
    }

    #[test]
    fn malformed_firefox_extensions_json_is_reported_without_false_data() {
        let temp = tempfile::tempdir().unwrap();
        let root = temp.path().join("fx.default");
        std::fs::create_dir_all(&root).unwrap();
        std::fs::write(root.join("extensions.json"), "{not json").unwrap();
        let report = inventory_browser_profiles(&[BrowserProfileRoot {
            browser: BrowserKind::Firefox,
            profile_id: "fx.default".into(),
            profile_name: Some("Same Name".into()),
            root,
        }]);
        assert!(report.extensions.is_empty());
        assert!(
            report.issues.iter().any(|issue| {
                issue.path.ends_with("extensions.json") && issue.detail.contains("malformed")
            }),
            "{:?}",
            report.issues
        );
    }

    #[test]
    fn structurally_malformed_metadata_containers_are_reported_without_panicking() {
        let temp = tempfile::tempdir().unwrap();
        let chromium = temp.path().join("Default");
        std::fs::create_dir_all(&chromium).unwrap();
        std::fs::write(
            chromium.join("Preferences"),
            serde_json::json!({"extensions":{"settings":[]}}).to_string(),
        )
        .unwrap();
        let firefox_wrong_container = temp.path().join("wrong-container.default");
        std::fs::create_dir_all(&firefox_wrong_container).unwrap();
        std::fs::write(
            firefox_wrong_container.join("extensions.json"),
            serde_json::json!({"addons":{}}).to_string(),
        )
        .unwrap();
        let firefox_bad_entry = temp.path().join("bad-entry.default");
        std::fs::create_dir_all(&firefox_bad_entry).unwrap();
        std::fs::write(
            firefox_bad_entry.join("extensions.json"),
            serde_json::json!({"addons":["corrupt"]}).to_string(),
        )
        .unwrap();

        let report = inventory_browser_profiles(&[
            chromium_root(&chromium, "default"),
            BrowserProfileRoot {
                browser: BrowserKind::Firefox,
                profile_id: "wrong-container".into(),
                profile_name: Some("Same Name".into()),
                root: firefox_wrong_container,
            },
            BrowserProfileRoot {
                browser: BrowserKind::Firefox,
                profile_id: "bad-entry".into(),
                profile_name: Some("Same Name".into()),
                root: firefox_bad_entry,
            },
        ]);
        assert!(report.extensions.is_empty(), "{:?}", report.extensions);
        for expected in [
            "extensions.settings is not an object",
            "addons is not an array",
            "addon entry is not an object",
        ] {
            assert!(
                report
                    .issues
                    .iter()
                    .any(|issue| issue.detail.contains(expected)),
                "missing {expected} in {:?}",
                report.issues
            );
        }
    }

    #[test]
    fn inventory_never_opens_browsing_content_stores() {
        assert!(is_inventory_metadata_file(Path::new("Preferences")));
        assert!(is_inventory_metadata_file(Path::new("Secure Preferences")));
        assert!(is_inventory_metadata_file(Path::new("manifest.json")));
        assert!(is_inventory_metadata_file(Path::new("messages.json")));
        assert!(is_inventory_metadata_file(Path::new("extensions.json")));
        for forbidden in [
            "History",
            "Cookies",
            "Web Data",
            "places.sqlite",
            "cookies.sqlite",
        ] {
            assert!(
                !is_inventory_metadata_file(Path::new(forbidden)),
                "{forbidden} must never be an inventory metadata file"
            );
        }

        let temp = tempfile::tempdir().unwrap();
        let chromium = temp.path().join("Default");
        let firefox = temp.path().join("fx.default");
        write_chromium_preferences(
            &chromium,
            "content-guard-chromium",
            "Content Guard Chromium",
        );
        write_firefox_extensions(
            &firefox,
            "content-guard@example.invalid",
            "Content Guard Firefox",
        );
        std::fs::write(chromium.join("History"), b"sqlite-like-history").unwrap();
        std::fs::create_dir_all(chromium.join("Network")).unwrap();
        std::fs::write(chromium.join("Network").join("Cookies"), b"cookies").unwrap();
        std::fs::write(firefox.join("places.sqlite"), b"places").unwrap();
        std::fs::write(firefox.join("cookies.sqlite"), b"cookies").unwrap();

        let opened = std::cell::RefCell::new(Vec::<PathBuf>::new());
        let forbidden_names = [
            "history",
            "cookies",
            "web data",
            "places.sqlite",
            "cookies.sqlite",
        ];
        let roots = vec![
            chromium_root(&chromium, "default"),
            BrowserProfileRoot {
                browser: BrowserKind::Firefox,
                profile_id: "fx.default".into(),
                profile_name: Some("Same Name".into()),
                root: firefox,
            },
        ];
        let report = inventory_browser_profiles_with_metadata_reader(&roots, &|path| {
            let file_name = path
                .file_name()
                .map(|name| name.to_string_lossy().to_ascii_lowercase())
                .unwrap_or_default();
            assert!(
                !forbidden_names.contains(&file_name.as_str()),
                "inventory attempted to open browsing content store {}",
                path.display()
            );
            opened.borrow_mut().push(path.to_path_buf());
            std::fs::read_to_string(path)
        });
        assert!(report.issues.is_empty(), "{:?}", report.issues);
        assert_eq!(report.extensions.len(), 2);
        let opened = opened.borrow();
        assert!(
            opened.iter().any(|path| path.ends_with("Preferences")),
            "Chromium metadata was not read: {opened:?}"
        );
        assert!(
            opened.iter().any(|path| path.ends_with("extensions.json")),
            "Firefox metadata was not read: {opened:?}"
        );
        assert!(
            opened.iter().all(|path| {
                path.file_name()
                    .map(|name| {
                        let name = name.to_string_lossy();
                        name.eq_ignore_ascii_case("Preferences")
                            || name.eq_ignore_ascii_case("Secure Preferences")
                            || name.eq_ignore_ascii_case("manifest.json")
                            || name.eq_ignore_ascii_case("messages.json")
                            || name.eq_ignore_ascii_case("extensions.json")
                    })
                    .unwrap_or(false)
            }),
            "inventory opened a non-metadata file: {opened:?}"
        );
    }

    #[test]
    fn internet_explorer_inventory_resolves_identity_source_policy_and_enabled_state() {
        let disabled_id = "{11111111-2222-3333-4444-555555555555}";
        let enabled_id = "{aaaaaaaa-bbbb-cccc-dddd-eeeeeeeeeeee}";
        let mut registry = MemoryIeRegistry::default();
        registry.add_subkey(
            InternetExplorerRegistryHive::LocalMachine,
            InternetExplorerRegistryView::X64,
            IE_BHO_KEY,
            disabled_id,
        );
        registry.add_string(
            InternetExplorerRegistryHive::CurrentUser,
            InternetExplorerRegistryView::X86,
            IE_TOOLBAR_KEY,
            disabled_id,
            "",
        );
        registry.add_string(
            InternetExplorerRegistryHive::LocalMachine,
            InternetExplorerRegistryView::X64,
            &format!(r"Software\Classes\CLSID\{disabled_id}"),
            "",
            "IE Fixture Addon",
        );
        registry.add_dword(
            InternetExplorerRegistryHive::CurrentUser,
            InternetExplorerRegistryView::X64,
            &format!(r"{IE_EXT_SETTINGS_KEY}\{disabled_id}"),
            "Flags",
            1,
        );
        registry.add_string(
            InternetExplorerRegistryHive::LocalMachine,
            InternetExplorerRegistryView::X64,
            IE_POLICY_CLSID_KEY,
            disabled_id,
            "0",
        );
        registry.add_subkey(
            InternetExplorerRegistryHive::CurrentUser,
            InternetExplorerRegistryView::X64,
            IE_EXPLORER_BARS_KEY,
            enabled_id,
        );

        let recording = RecordingIeRegistry {
            inner: &registry,
            key_paths: std::cell::RefCell::new(Vec::new()),
        };
        let report = inventory_internet_explorer_addons(&recording);
        assert!(report.issues.is_empty(), "{:?}", report.issues);
        assert_eq!(report.extensions.len(), 2);

        let disabled = report
            .extensions
            .iter()
            .find(|extension| extension.extension_id == disabled_id)
            .unwrap();
        assert_eq!(disabled.browser, BrowserKind::InternetExplorer);
        assert_eq!(
            disabled.stable_id,
            format!("internetexplorer|current-user|{disabled_id}")
        );
        assert_eq!(disabled.profile_id, "current-user");
        assert_eq!(disabled.name.as_deref(), Some("IE Fixture Addon"));
        assert!(!disabled.enabled);
        assert!(disabled.managed_or_policy);
        let source = disabled.install_location.as_deref().unwrap();
        assert!(
            source.contains("browser-helper-object:hklm:x64"),
            "{source}"
        );
        assert!(source.contains("toolbar:hkcu:x86"), "{source}");
        assert_eq!(disabled.path, None);

        let enabled_normalized = enabled_id.to_ascii_uppercase();
        let enabled = report
            .extensions
            .iter()
            .find(|extension| extension.extension_id == enabled_normalized)
            .unwrap();
        assert!(enabled.enabled);
        assert!(!enabled.managed_or_policy);
        assert!(
            enabled
                .install_location
                .as_deref()
                .unwrap()
                .contains("explorer-bar:hkcu:x64")
        );

        for key_path in recording.key_paths.borrow().iter() {
            assert!(
                [
                    IE_BHO_KEY,
                    IE_TOOLBAR_KEY,
                    IE_URL_SEARCH_HOOKS_KEY,
                    IE_EXPLORER_BARS_KEY,
                    IE_EXTENSIONS_KEY,
                    IE_EXT_SETTINGS_KEY,
                    IE_POLICY_CLSID_KEY,
                    r"Software\Classes\CLSID",
                ]
                .iter()
                .any(|prefix| key_path.starts_with(prefix)),
                "IE inventory escaped its narrow metadata registry surface: {key_path}"
            );
            let lower = key_path.to_ascii_lowercase();
            assert!(
                !lower.contains("history") && !lower.contains("cookie"),
                "IE inventory must not enumerate browsing content: {key_path}"
            );
        }
    }

    #[test]
    fn absent_internet_explorer_registry_keys_are_empty_not_errors() {
        let registry = MemoryIeRegistry::default();
        let report = inventory_internet_explorer_addons(&registry);
        assert!(report.extensions.is_empty());
        assert!(report.issues.is_empty(), "{:?}", report.issues);
    }

    #[test]
    fn malformed_or_locked_internet_explorer_registry_metadata_is_an_issue() {
        let valid_id = "{22222222-3333-4444-5555-666666666666}";
        let mut registry = MemoryIeRegistry::default();
        registry.add_subkey(
            InternetExplorerRegistryHive::LocalMachine,
            InternetExplorerRegistryView::X64,
            IE_EXTENSIONS_KEY,
            "{not-a-guid}",
        );
        registry.add_subkey(
            InternetExplorerRegistryHive::LocalMachine,
            InternetExplorerRegistryView::X64,
            IE_BHO_KEY,
            valid_id,
        );
        registry.add_string(
            InternetExplorerRegistryHive::LocalMachine,
            InternetExplorerRegistryView::X64,
            IE_POLICY_CLSID_KEY,
            valid_id,
            "sometimes",
        );
        registry.add_error_key(
            InternetExplorerRegistryHive::LocalMachine,
            InternetExplorerRegistryView::X64,
            IE_TOOLBAR_KEY,
        );

        let report = inventory_internet_explorer_addons(&registry);
        assert!(
            report
                .extensions
                .iter()
                .any(|extension| extension.extension_id == valid_id)
        );
        assert!(
            !report
                .extensions
                .iter()
                .any(|extension| extension.extension_id == "{not-a-guid}")
        );
        let valid = report
            .extensions
            .iter()
            .find(|extension| extension.extension_id == valid_id)
            .unwrap();
        assert!(valid.managed_or_policy);
        assert!(valid.enabled);
        for expected in [
            "extension id \"{not-a-guid}\" is malformed",
            "policy value",
            "registry key unavailable",
        ] {
            assert!(
                report
                    .issues
                    .iter()
                    .any(|issue| issue.detail.contains(expected)),
                "missing {expected} in {:?}",
                report.issues
            );
        }
    }
}
