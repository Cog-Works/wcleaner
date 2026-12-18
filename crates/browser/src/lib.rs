use serde::{Deserialize, Serialize};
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
    pub cache_root: Option<PathBuf>,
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
        let disk_manifest;
        let manifest: Option<&serde_json::Value> = match entry.get("manifest") {
            Some(value) if value.is_object() => Some(value),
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
            None => {
                disk_manifest = path.as_ref().and_then(|path| {
                    read_chromium_manifest(root, path, &mut report, read_metadata)
                });
                disk_manifest.as_ref()
            }
        };
        let (name, version) =
            chromium_manifest_metadata(manifest, path.as_deref(), root, &mut report, read_metadata);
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
            cache_root: None,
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

#[derive(Deserialize)]
struct ChromiumProfileHeader {
    #[serde(default)]
    profile: Option<ChromiumProfileInfo>,
}

#[derive(Deserialize)]
struct ChromiumProfileInfo {
    #[serde(default)]
    name: Option<String>,
}

fn chromium_profile_name(profile_root: &Path) -> Option<String> {
    for file in ["Secure Preferences", "Preferences"] {
        let Ok(text) = std::fs::read_to_string(profile_root.join(file)) else {
            continue;
        };
        // Only the tiny profile header is materialized; the multi-megabyte
        // extensions tree is parsed by the inventory pass, not discovery.
        let Ok(header) = serde_json::from_str::<ChromiumProfileHeader>(&text) else {
            continue;
        };
        if let Some(name) = header.profile.and_then(|profile| profile.name) {
            return Some(name);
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
            let opera_local =
                local_app_data.map(|local| local.join("Opera Software").join("Opera Stable"));
            roots.push(discover_opera_profile_root(&opera, opera_local.as_deref()));
        }
        let firefox_local_profiles =
            local_app_data.map(|local| local.join("Mozilla").join("Firefox").join("Profiles"));
        roots.extend(discover_firefox_profile_roots_with_cache_roots(
            &roaming_app_data
                .join("Mozilla")
                .join("Firefox")
                .join("Profiles"),
            firefox_local_profiles.as_deref(),
        ));
    }
    roots.sort_by(|left, right| {
        left.browser
            .cmp(&right.browser)
            .then(left.profile_id.cmp(&right.profile_id))
    });
    roots
}

fn opera_profile_markers_exist(path: &Path) -> bool {
    ["Preferences", "Secure Preferences", "Bookmarks", "History"]
        .iter()
        .any(|name| path.join(name).is_file())
        || path.join("Network").is_dir()
}

pub fn discover_opera_profile_root(
    opera_root: &Path,
    opera_local_root: Option<&Path>,
) -> BrowserProfileRoot {
    let default_profile = opera_root.join("Default");
    let default_has_markers = opera_profile_markers_exist(&default_profile);
    let root_has_markers = opera_profile_markers_exist(opera_root);
    let use_default = default_has_markers || (!root_has_markers && default_profile.is_dir());
    let root = if use_default {
        default_profile
    } else {
        opera_root.to_path_buf()
    };
    let cache_root = opera_local_root.map(|local_root| {
        if use_default {
            local_root.join("Default")
        } else {
            local_root.to_path_buf()
        }
    });
    BrowserProfileRoot {
        browser: BrowserKind::Opera,
        profile_id: "opera-stable".into(),
        profile_name: Some("Opera Stable".into()),
        root,
        cache_root,
    }
}

pub fn discover_firefox_profile_roots(profiles_root: &Path) -> Vec<BrowserProfileRoot> {
    discover_firefox_profile_roots_with_cache_roots(profiles_root, None)
}

fn discover_firefox_profile_roots_with_cache_roots(
    profiles_root: &Path,
    local_profiles_root: Option<&Path>,
) -> Vec<BrowserProfileRoot> {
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
            let cache_root = local_profiles_root.map(|local_root| local_root.join(&profile_id));
            profiles.push(BrowserProfileRoot {
                browser: BrowserKind::Firefox,
                profile_name: Some(profile_id.clone()),
                profile_id,
                root: path,
                cache_root,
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
        cache_root: None,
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
#[serde(rename_all = "snake_case")]
pub enum BrowserExtensionRemovalWorkflow {
    DirectRemoval,
    UninstallPlusResidueReview,
}

#[derive(Clone, Debug, Eq, PartialEq, Serialize)]
#[serde(rename_all = "snake_case")]
pub enum BrowserExtensionRemovalSupport {
    Implemented,
    RefusedManagedOrPolicy,
    Unsupported,
}

#[derive(Clone, Debug, Eq, PartialEq, Serialize)]
pub struct BrowserExtensionRemovalAssessment {
    pub workflow: BrowserExtensionRemovalWorkflow,
    pub support: BrowserExtensionRemovalSupport,
    pub reasons: Vec<String>,
    pub uncertainties: Vec<String>,
}

pub fn assess_browser_extension_removal(
    extension: &BrowserExtension,
) -> BrowserExtensionRemovalAssessment {
    let workflow = match extension.browser {
        BrowserKind::Edge => BrowserExtensionRemovalWorkflow::UninstallPlusResidueReview,
        BrowserKind::Chrome
        | BrowserKind::Opera
        | BrowserKind::Firefox
        | BrowserKind::InternetExplorer => BrowserExtensionRemovalWorkflow::DirectRemoval,
    };
    let mut reasons = Vec::new();
    let mut uncertainties = vec![
        "browser sync, extension-store policy, or enterprise policy can reinstall an extension outside the local removal guarantee".into(),
        "browser must remain closed through mutation and post-mutation verification".into(),
    ];
    let support = if extension.managed_or_policy {
        reasons.push(
            "managed or policy-controlled extensions are never mutated by the removal workflow"
                .into(),
        );
        BrowserExtensionRemovalSupport::RefusedManagedOrPolicy
    } else {
        match extension.browser {
            BrowserKind::Firefox => {
                if removable_firefox_location(extension.install_location.as_deref()) {
                    reasons.push("Firefox direct removal is implemented only for profile-owned regular extensions".into());
                    uncertainties.push(
                        "extension-settings, extension-preferences, startup-cache, and sync residue require explicit post-removal review".into(),
                    );
                    BrowserExtensionRemovalSupport::Implemented
                } else {
                    reasons.push(format!(
                        "Firefox install location {:?} is not profile-owned; direct removal is refused",
                        extension.install_location
                    ));
                    BrowserExtensionRemovalSupport::Unsupported
                }
            }
            BrowserKind::Edge => {
                reasons.push(
                    "Edge uses the uninstall-plus-residue-review workflow, but inventory does not yet correlate the extension with a supported Windows package identity or uninstall broker"
                        .into(),
                );
                reasons.push(
                    "Chromium Secure Preferences is tamper-signed, so direct profile editing is unsafe"
                        .into(),
                );
                BrowserExtensionRemovalSupport::Unsupported
            }
            BrowserKind::Chrome | BrowserKind::Opera => {
                reasons.push(
                    "Chromium Secure Preferences is tamper-signed and no supported noninteractive browser-native removal flow is implemented"
                        .into(),
                );
                BrowserExtensionRemovalSupport::Unsupported
            }
            BrowserKind::InternetExplorer => {
                reasons.push(
                    "legacy Internet Explorer COM/registry removal semantics require real IE11 fixture validation before mutation"
                        .into(),
                );
                BrowserExtensionRemovalSupport::Unsupported
            }
        }
    };
    BrowserExtensionRemovalAssessment {
        workflow,
        support,
        reasons,
        uncertainties,
    }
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

fn valid_firefox_extension_id(extension_id: &str) -> bool {
    !extension_id.is_empty()
        && extension_id.len() <= 256
        && !matches!(extension_id, "." | "..")
        && !extension_id
            .chars()
            .any(|c| c.is_control() || matches!(c, '/' | '\\'))
}

#[derive(Clone, Debug, Eq, PartialEq, Serialize)]
pub struct FirefoxExtensionRemovedEntry {
    pub extension_id: String,
    pub entry: serde_json::Value,
}

#[derive(Clone, Debug, Eq, PartialEq, Serialize)]
pub struct FirefoxExtensionBatchRemovalPlan {
    pub extension_ids: Vec<String>,
    pub removed_entries: Vec<FirefoxExtensionRemovedEntry>,
    pub updated_extensions_json: String,
    pub remaining_extension_ids: Vec<String>,
    pub addon_count_before: usize,
}

fn validate_firefox_extension_entry(
    extension_id: &str,
    entry: &serde_json::Value,
) -> Result<(), String> {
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
    if entry.get("isSystem").and_then(serde_json::Value::as_bool) == Some(true) {
        return Err(format!(
            "extension {extension_id} is managed/system-controlled; removal refused"
        ));
    }
    Ok(())
}

pub fn plan_firefox_extension_batch_removal(
    extensions_json_text: &str,
    extension_ids: &[String],
) -> Result<FirefoxExtensionBatchRemovalPlan, String> {
    if extension_ids.is_empty() {
        return Err("firefox extension batch removal requires at least one extension id".into());
    }
    let mut seen = std::collections::BTreeSet::new();
    for extension_id in extension_ids {
        if !valid_firefox_extension_id(extension_id) {
            return Err(
                "extension id is empty, too long, a path component, or contains control/separator characters".into(),
            );
        }
        if !seen.insert(extension_id.as_str()) {
            return Err(format!(
                "duplicate extension id in firefox batch removal: {extension_id}"
            ));
        }
    }
    let mut json: serde_json::Value = serde_json::from_str(extensions_json_text)
        .map_err(|error| format!("extensions.json is malformed: {error}"))?;
    let addons = json
        .get_mut("addons")
        .and_then(serde_json::Value::as_array_mut)
        .ok_or_else(|| "extensions.json has no addons array".to_string())?;
    let addon_count_before = addons.len();
    let mut removed_entries = Vec::with_capacity(extension_ids.len());
    for extension_id in extension_ids {
        let matches = addons
            .iter()
            .filter(|addon| {
                addon.get("id").and_then(serde_json::Value::as_str) == Some(extension_id.as_str())
            })
            .count();
        if matches != 1 {
            return Err(format!(
                "extension id must resolve to exactly one extensions.json entry, found {matches}"
            ));
        }
        let entry = addons
            .iter()
            .find(|addon| {
                addon.get("id").and_then(serde_json::Value::as_str) == Some(extension_id.as_str())
            })
            .expect("count checked above")
            .clone();
        validate_firefox_extension_entry(extension_id, &entry)?;
        removed_entries.push(FirefoxExtensionRemovedEntry {
            extension_id: extension_id.clone(),
            entry,
        });
    }
    let target_ids = extension_ids
        .iter()
        .map(String::as_str)
        .collect::<std::collections::BTreeSet<_>>();
    *addons = addons
        .iter()
        .filter(|addon| {
            !addon
                .get("id")
                .and_then(serde_json::Value::as_str)
                .is_some_and(|id| target_ids.contains(id))
        })
        .cloned()
        .collect();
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
    Ok(FirefoxExtensionBatchRemovalPlan {
        extension_ids: extension_ids.to_vec(),
        removed_entries,
        updated_extensions_json,
        remaining_extension_ids,
        addon_count_before,
    })
}

pub fn plan_firefox_extension_removal(
    extensions_json_text: &str,
    extension_id: &str,
) -> Result<FirefoxExtensionRemovalPlan, String> {
    let batch =
        plan_firefox_extension_batch_removal(extensions_json_text, &[extension_id.to_string()])?;
    let removed = batch
        .removed_entries
        .into_iter()
        .next()
        .expect("single removal plan always has one entry");
    Ok(FirefoxExtensionRemovalPlan {
        extension_id: extension_id.to_string(),
        removed_entry: removed.entry,
        updated_extensions_json: batch.updated_extensions_json,
        remaining_extension_ids: batch.remaining_extension_ids,
        addon_count_before: batch.addon_count_before,
    })
}

pub fn verify_firefox_extension_removal(
    updated_extensions_json_text: &str,
    plan: &FirefoxExtensionRemovalPlan,
) -> Result<(), String> {
    let actual: serde_json::Value = serde_json::from_str(updated_extensions_json_text)
        .map_err(|error| format!("updated extensions.json is malformed: {error}"))?;
    let expected: serde_json::Value = serde_json::from_str(&plan.updated_extensions_json)
        .map_err(|error| format!("planned extensions.json is malformed: {error}"))?;
    let target_still_present = actual
        .get("addons")
        .and_then(serde_json::Value::as_array)
        .is_some_and(|addons| {
            addons.iter().any(|addon| {
                addon.get("id").and_then(serde_json::Value::as_str)
                    == Some(plan.extension_id.as_str())
            })
        });
    if target_still_present {
        return Err(format!(
            "extension {} is still present after removal",
            plan.extension_id
        ));
    }
    if actual != expected {
        return Err(
            "post-removal extensions.json differs from the approved exact result; other extension or browser metadata may have changed"
                .into(),
        );
    }
    Ok(())
}

pub fn verify_firefox_extension_batch_removal(
    updated_extensions_json_text: &str,
    plan: &FirefoxExtensionBatchRemovalPlan,
) -> Result<(), String> {
    let actual: serde_json::Value = serde_json::from_str(updated_extensions_json_text)
        .map_err(|error| format!("updated extensions.json is malformed: {error}"))?;
    let expected: serde_json::Value = serde_json::from_str(&plan.updated_extensions_json)
        .map_err(|error| format!("planned extensions.json is malformed: {error}"))?;
    let target_ids = plan
        .extension_ids
        .iter()
        .map(String::as_str)
        .collect::<std::collections::BTreeSet<_>>();
    let still_present = actual
        .get("addons")
        .and_then(serde_json::Value::as_array)
        .into_iter()
        .flatten()
        .filter_map(|addon| addon.get("id").and_then(serde_json::Value::as_str))
        .filter(|id| target_ids.contains(*id))
        .collect::<Vec<_>>();
    if !still_present.is_empty() {
        return Err(format!(
            "firefox batch removal target(s) still present after removal: {}",
            still_present.join(", ")
        ));
    }
    if actual != expected {
        return Err(
            "post-removal extensions.json differs from the approved exact result; other extension or browser metadata may have changed"
                .into(),
        );
    }
    Ok(())
}

pub fn firefox_extension_payload_candidates(
    profile_root: &Path,
    extension_id: &str,
) -> Vec<PathBuf> {
    if !valid_firefox_extension_id(extension_id) {
        return Vec::new();
    }
    let extensions_dir = profile_root.join("extensions");
    vec![
        extensions_dir.join(format!("{extension_id}.xpi")),
        extensions_dir.join(extension_id),
    ]
}

#[derive(Clone, Debug, Default, Eq, PartialEq)]
pub struct FirefoxExtensionPayloadCandidates {
    pub paths: Vec<PathBuf>,
    pub refused_declared_paths: Vec<String>,
}

fn path_component_key(component: &std::ffi::OsStr) -> String {
    let text = component.to_string_lossy();
    if cfg!(windows) {
        text.to_lowercase()
    } else {
        text.into_owned()
    }
}

fn lexical_path_components(path: &Path) -> Result<Vec<String>, String> {
    let mut components = Vec::new();
    for component in path.components() {
        match component {
            Component::Prefix(prefix) => {
                components.push(format!("prefix:{}", path_component_key(prefix.as_os_str())))
            }
            Component::RootDir => components.push("root".into()),
            Component::CurDir => {}
            Component::ParentDir => {
                return Err("path contains parent traversal".into());
            }
            Component::Normal(part) => {
                components.push(format!("normal:{}", path_component_key(part)));
            }
        }
    }
    Ok(components)
}

fn declared_firefox_payload_path(profile_root: &Path, declared: &str) -> Result<PathBuf, String> {
    if declared.is_empty() || declared.len() > 1024 || declared.chars().any(char::is_control) {
        return Err(
            "declared payload path is empty, too long, or contains control characters".into(),
        );
    }
    let declared_path = Path::new(declared);
    let extensions_dir = profile_root.join("extensions");
    if declared_path.is_absolute() {
        let declared_components = lexical_path_components(declared_path)?;
        let extensions_components = lexical_path_components(&extensions_dir)?;
        if declared_components.len() != extensions_components.len() + 1
            || !declared_components.starts_with(&extensions_components)
        {
            return Err(
                "declared payload path is outside the exact profile extensions directory".into(),
            );
        }
        let file_name = declared_path
            .file_name()
            .ok_or_else(|| "declared payload path has no file name".to_string())?;
        return Ok(extensions_dir.join(file_name));
    }

    let mut normal_components = Vec::new();
    for component in declared_path.components() {
        match component {
            Component::Normal(part) => normal_components.push(part),
            Component::CurDir => {}
            Component::Prefix(_) | Component::RootDir | Component::ParentDir => {
                return Err(
                    "declared relative payload path contains a root, prefix, or parent traversal"
                        .into(),
                );
            }
        }
    }
    if normal_components.len() == 2 && path_component_key(normal_components[0]) == "extensions" {
        return Ok(extensions_dir.join(normal_components[1]));
    }
    Err("declared relative payload path is not extensions/<name>".into())
}

pub fn firefox_extension_payload_candidates_for_entry(
    profile_root: &Path,
    extension_id: &str,
    removed_entry: &serde_json::Value,
) -> FirefoxExtensionPayloadCandidates {
    let mut paths = firefox_extension_payload_candidates(profile_root, extension_id);
    let mut refused_declared_paths = Vec::new();
    if let Some(declared) = removed_entry
        .get("path")
        .and_then(serde_json::Value::as_str)
    {
        match declared_firefox_payload_path(profile_root, declared) {
            Ok(path) => {
                if !paths.contains(&path) {
                    paths.push(path);
                }
            }
            Err(error) => refused_declared_paths.push(format!("{declared}: {error}")),
        }
    }
    paths.sort();
    paths.dedup();
    FirefoxExtensionPayloadCandidates {
        paths,
        refused_declared_paths,
    }
}

fn path_presence(path: &Path) -> Result<bool, String> {
    match std::fs::symlink_metadata(path) {
        Ok(_) => Ok(true),
        Err(error) if error.kind() == std::io::ErrorKind::NotFound => Ok(false),
        Err(error) => Err(format!("{}: {error}", path.display())),
    }
}

fn canonical_identity_key(path: &Path) -> String {
    let text = path.display().to_string();
    if !cfg!(windows) {
        return text;
    }
    let mut text = text.replace('/', "\\");
    if let Some(rest) = text.strip_prefix(r"\\?\UNC\") {
        text = format!(r"\\{rest}");
    } else if let Some(rest) = text.strip_prefix(r"\\?\") {
        text = rest.to_string();
    }
    while text.len() > 3 && text.ends_with('\\') {
        text.pop();
    }
    text.to_lowercase()
}

fn ensure_unredirected_existing_file(path: &Path, description: &str) -> Result<(), String> {
    let metadata = std::fs::symlink_metadata(path)
        .map_err(|error| format!("{description} metadata is unavailable: {error}"))?;
    if !metadata.is_file() || metadata.file_type().is_symlink() {
        return Err(format!("{description} is not a real unredirected file"));
    }
    let canonical = std::fs::canonicalize(path)
        .map_err(|error| format!("{description} cannot be canonicalized: {error}"))?;
    if canonical_identity_key(&canonical) != canonical_identity_key(path) {
        return Err(format!(
            "{description} is redirected or non-canonical; profile isolation cannot be proven"
        ));
    }
    Ok(())
}

fn ensure_unredirected_existing_directory(path: &Path, description: &str) -> Result<(), String> {
    let metadata = std::fs::symlink_metadata(path).map_err(|error| {
        format!("{description} metadata is unavailable before mutation: {error}")
    })?;
    if !metadata.is_dir() || metadata.file_type().is_symlink() {
        return Err(format!(
            "{description} is not a real unredirected directory; removal refused"
        ));
    }
    let canonical = std::fs::canonicalize(path).map_err(|error| {
        format!("{description} cannot be canonicalized before mutation: {error}")
    })?;
    if canonical_identity_key(&canonical) != canonical_identity_key(path) {
        return Err(format!(
            "{description} is redirected or non-canonical; removal refused to preserve profile isolation"
        ));
    }
    Ok(())
}

fn ensure_unredirected_firefox_profile(profile_root: &Path) -> Result<(), String> {
    ensure_unredirected_existing_directory(profile_root, "firefox profile root")?;
    let extensions_dir = profile_root.join("extensions");
    match path_presence(&extensions_dir) {
        Ok(true) => ensure_unredirected_existing_directory(
            &extensions_dir,
            "firefox profile extensions directory",
        ),
        Ok(false) => Ok(()),
        Err(error) => Err(format!(
            "firefox profile extensions directory presence is unavailable before mutation: {error}"
        )),
    }
}

fn ensure_unredirected_payload_candidate(
    profile_root: &Path,
    candidate: &Path,
) -> Result<(), String> {
    let extensions_dir = profile_root.join("extensions");
    let canonical_extensions = std::fs::canonicalize(&extensions_dir).map_err(|error| {
        format!(
            "profile extensions directory cannot be canonicalized before payload quarantine: {error}"
        )
    })?;
    let canonical_candidate = std::fs::canonicalize(candidate).map_err(|error| {
        format!(
            "payload {} cannot be canonicalized before quarantine: {error}",
            candidate.display()
        )
    })?;
    if canonical_identity_key(&canonical_candidate) != canonical_identity_key(candidate) {
        return Err(format!(
            "payload {} is a link, junction, or non-canonical path; quarantine refused",
            candidate.display()
        ));
    }
    let Some(parent) = canonical_candidate.parent() else {
        return Err(format!(
            "payload {} has no parent directory; quarantine refused",
            candidate.display()
        ));
    };
    if canonical_identity_key(parent) != canonical_identity_key(&canonical_extensions) {
        return Err(format!(
            "payload {} resolves outside the exact profile extensions directory; quarantine refused",
            candidate.display()
        ));
    }
    Ok(())
}

#[derive(Clone, Debug, Default, Eq, PartialEq, Serialize)]
pub struct FirefoxExtensionResidueScan {
    pub remaining_payload_paths: Vec<String>,
    pub metadata_files_reviewed: Vec<String>,
    pub metadata_reference_paths: Vec<String>,
    pub scan_warnings: Vec<String>,
}

impl FirefoxExtensionResidueScan {
    pub fn requires_review(&self) -> bool {
        !self.remaining_payload_paths.is_empty()
            || !self.metadata_reference_paths.is_empty()
            || !self.scan_warnings.is_empty()
    }
}

fn json_references_extension_id(value: &serde_json::Value, extension_id: &str) -> bool {
    match value {
        serde_json::Value::Object(map) => {
            map.keys().any(|key| key == extension_id)
                || map
                    .values()
                    .any(|child| json_references_extension_id(child, extension_id))
        }
        serde_json::Value::Array(items) => items
            .iter()
            .any(|child| json_references_extension_id(child, extension_id)),
        serde_json::Value::String(text) => text == extension_id,
        _ => false,
    }
}

pub fn scan_firefox_extension_residue(
    profile_root: &Path,
    extension_id: &str,
    payload_candidates: &[PathBuf],
) -> FirefoxExtensionResidueScan {
    let mut scan = FirefoxExtensionResidueScan::default();
    if !valid_firefox_extension_id(extension_id) {
        scan.scan_warnings
            .push("extension ID is invalid; residue scan refused".into());
        return scan;
    }
    for candidate in payload_candidates {
        match path_presence(candidate) {
            Ok(true) => scan
                .remaining_payload_paths
                .push(candidate.display().to_string()),
            Ok(false) => {}
            Err(error) => scan
                .scan_warnings
                .push(format!("payload presence could not be verified: {error}")),
        }
    }
    for file_name in [
        "extensions.json",
        "extension-settings.json",
        "extension-preferences.json",
    ] {
        let path = profile_root.join(file_name);
        match path_presence(&path) {
            Ok(true) => {}
            Ok(false) => continue,
            Err(error) => {
                scan.scan_warnings.push(format!(
                    "residue metadata presence could not be verified: {error}"
                ));
                continue;
            }
        }
        if let Err(error) = ensure_unredirected_existing_file(&path, "residue metadata file") {
            scan.scan_warnings.push(error);
            continue;
        }
        scan.metadata_files_reviewed
            .push(path.display().to_string());
        let text = match std::fs::read_to_string(&path) {
            Ok(text) => text,
            Err(error) => {
                scan.scan_warnings.push(format!(
                    "residue metadata {} is unreadable: {error}",
                    path.display()
                ));
                continue;
            }
        };
        let json = match serde_json::from_str::<serde_json::Value>(&text) {
            Ok(json) => json,
            Err(error) => {
                scan.scan_warnings.push(format!(
                    "residue metadata {} is malformed: {error}",
                    path.display()
                ));
                continue;
            }
        };
        if json_references_extension_id(&json, extension_id) {
            scan.metadata_reference_paths
                .push(path.display().to_string());
        }
    }
    scan.remaining_payload_paths.sort();
    scan.metadata_files_reviewed.sort();
    scan.metadata_reference_paths.sort();
    scan.scan_warnings.sort();
    scan
}

#[derive(Clone, Debug, Eq, PartialEq, Serialize)]
#[serde(rename_all = "snake_case")]
pub enum FirefoxExtensionRemovalCompletion {
    Verified,
    VerifiedWithResidue,
    Uncertain,
}

#[derive(Clone, Debug, Eq, PartialEq, Serialize)]
pub struct FirefoxExtensionRemovalStateEvidence {
    pub extensions_json_sha256: String,
    pub extension_ids: Vec<String>,
    pub target_present: bool,
    pub payload_paths_present: Vec<String>,
    pub payload_presence_warnings: Vec<String>,
}

#[derive(Clone, Debug, Eq, PartialEq, Serialize)]
pub struct FirefoxExtensionPayloadQuarantine {
    pub path: String,
    pub backup_id: String,
}

#[derive(Clone, Debug, Eq, PartialEq, Serialize)]
pub struct FirefoxExtensionRemovalExecution {
    pub completion: FirefoxExtensionRemovalCompletion,
    pub extension_id: String,
    pub profile_root: String,
    pub extensions_json_copy_backup_id: String,
    pub before: FirefoxExtensionRemovalStateEvidence,
    pub after: Option<FirefoxExtensionRemovalStateEvidence>,
    pub metadata_removed_verified: bool,
    pub other_extensions_unchanged: bool,
    pub verification_error: Option<String>,
    pub residue_review: FirefoxExtensionResidueScan,
    pub residue_review_required: bool,
    pub payload_quarantine: Vec<FirefoxExtensionPayloadQuarantine>,
    pub refused_payload_paths: Vec<String>,
    pub running_processes_before: usize,
    pub running_processes_after: Option<usize>,
    pub running_processes_after_error: Option<String>,
    pub completion_uncertainties: Vec<String>,
    pub explicit_caveats: Vec<String>,
    pub reversal: String,
}

pub struct FirefoxExtensionJsonBackup {
    pub backup_id: String,
    pub contents: Vec<u8>,
}

pub trait FirefoxExtensionRemovalDelegate {
    fn backup_extensions_json(&mut self, path: &Path)
    -> Result<FirefoxExtensionJsonBackup, String>;
    fn quarantine_payload(&mut self, path: &Path) -> Result<String, String>;
    fn running_firefox_processes(&mut self) -> Result<usize, String>;
}

fn sha256_hex(bytes: &[u8]) -> String {
    let mut hasher = sha2::Sha256::default();
    sha2::Digest::update(&mut hasher, bytes);
    sha2::Digest::finalize(hasher)
        .iter()
        .map(|byte| format!("{byte:02x}"))
        .collect()
}

fn firefox_extension_state_evidence(
    extensions_json_text: &str,
    extensions_json_sha256: String,
    extension_id: &str,
    payload_candidates: &[PathBuf],
) -> Result<FirefoxExtensionRemovalStateEvidence, String> {
    let json: serde_json::Value = serde_json::from_str(extensions_json_text)
        .map_err(|error| format!("extensions.json is malformed: {error}"))?;
    let addons = json
        .get("addons")
        .and_then(serde_json::Value::as_array)
        .ok_or_else(|| "extensions.json has no addons array".to_string())?;
    let extension_ids = addons
        .iter()
        .filter_map(|addon| {
            addon
                .get("id")
                .and_then(serde_json::Value::as_str)
                .map(str::to_string)
        })
        .collect::<Vec<_>>();
    let target_present = extension_ids.iter().any(|id| id == extension_id);
    let mut payload_paths_present = Vec::new();
    let mut payload_presence_warnings = Vec::new();
    for candidate in payload_candidates {
        match path_presence(candidate) {
            Ok(true) => payload_paths_present.push(candidate.display().to_string()),
            Ok(false) => {}
            Err(error) => payload_presence_warnings.push(error),
        }
    }
    payload_paths_present.sort();
    payload_presence_warnings.sort();
    Ok(FirefoxExtensionRemovalStateEvidence {
        extensions_json_sha256,
        extension_ids,
        target_present,
        payload_paths_present,
        payload_presence_warnings,
    })
}

fn new_extensions_json_staging(path: &Path) -> Result<(PathBuf, std::fs::File), String> {
    for attempt in 0..100u32 {
        let file_name = if attempt == 0 {
            ".wcleaner-extensions.json.tmp".to_string()
        } else {
            format!(".wcleaner-extensions.json.{attempt}.tmp")
        };
        let staging = path.with_file_name(file_name);
        match std::fs::OpenOptions::new()
            .create_new(true)
            .write(true)
            .open(&staging)
        {
            Ok(file) => return Ok((staging, file)),
            Err(error) if error.kind() == std::io::ErrorKind::AlreadyExists => continue,
            Err(error) => {
                return Err(format!("failed to open staged extensions.json: {error}"));
            }
        }
    }
    Err("failed to allocate a unique staged extensions.json path".into())
}

fn replace_extensions_json(path: &Path, updated_extensions_json: &str) -> Result<(), String> {
    let permissions = std::fs::metadata(path)
        .map_err(|error| format!("extensions.json metadata unreadable before mutation: {error}"))?
        .permissions();
    let (staging, mut file) = new_extensions_json_staging(path)?;
    let write_result = (|| -> Result<(), String> {
        std::io::Write::write_all(&mut file, updated_extensions_json.as_bytes())
            .map_err(|error| format!("failed to write staged extensions.json: {error}"))?;
        file.sync_all()
            .map_err(|error| format!("failed to flush staged extensions.json: {error}"))?;
        std::fs::set_permissions(&staging, permissions)
            .map_err(|error| format!("failed to preserve extensions.json permissions: {error}"))?;
        Ok(())
    })();
    drop(file);
    if let Err(error) = write_result {
        let _ = std::fs::remove_file(&staging);
        return Err(error);
    }
    std::fs::rename(&staging, path).map_err(|error| {
        format!("failed to replace extensions.json: {error}; completion is uncertain and the backup must be reviewed")
    })
}

#[derive(Clone, Debug, Eq, PartialEq, Serialize)]
pub struct FirefoxExtensionBatchRemovalStateEvidence {
    pub extensions_json_sha256: String,
    pub extension_ids: Vec<String>,
    pub target_extension_ids_present: Vec<String>,
    pub payload_paths_present: Vec<String>,
    pub payload_presence_warnings: Vec<String>,
}

#[derive(Clone, Debug, Eq, PartialEq, Serialize)]
pub struct FirefoxExtensionBatchRemovalExecution {
    pub completion: FirefoxExtensionRemovalCompletion,
    pub extension_ids: Vec<String>,
    pub profile_root: String,
    pub extensions_json_copy_backup_id: String,
    pub before: FirefoxExtensionBatchRemovalStateEvidence,
    pub after: Option<FirefoxExtensionBatchRemovalStateEvidence>,
    pub metadata_removed_verified: bool,
    pub other_extensions_unchanged: bool,
    pub verification_error: Option<String>,
    pub residue_review: FirefoxExtensionResidueScan,
    pub residue_review_required: bool,
    pub payload_quarantine: Vec<FirefoxExtensionPayloadQuarantine>,
    pub refused_payload_paths: Vec<String>,
    pub running_processes_before: usize,
    pub running_processes_after: Option<usize>,
    pub running_processes_after_error: Option<String>,
    pub completion_uncertainties: Vec<String>,
    pub explicit_caveats: Vec<String>,
    pub reversal: String,
}

fn firefox_extension_batch_state_evidence(
    extensions_json_text: &str,
    extensions_json_sha256: String,
    target_extension_ids: &[String],
    payload_candidates: &[PathBuf],
) -> Result<FirefoxExtensionBatchRemovalStateEvidence, String> {
    let json: serde_json::Value = serde_json::from_str(extensions_json_text)
        .map_err(|error| format!("extensions.json is malformed: {error}"))?;
    let addons = json
        .get("addons")
        .and_then(serde_json::Value::as_array)
        .ok_or_else(|| "extensions.json has no addons array".to_string())?;
    let extension_ids = addons
        .iter()
        .filter_map(|addon| {
            addon
                .get("id")
                .and_then(serde_json::Value::as_str)
                .map(str::to_string)
        })
        .collect::<Vec<_>>();
    let target_extension_ids_present = target_extension_ids
        .iter()
        .filter(|target| extension_ids.iter().any(|id| id == *target))
        .cloned()
        .collect();
    let mut payload_paths_present = Vec::new();
    let mut payload_presence_warnings = Vec::new();
    for candidate in payload_candidates {
        match path_presence(candidate) {
            Ok(true) => payload_paths_present.push(candidate.display().to_string()),
            Ok(false) => {}
            Err(error) => payload_presence_warnings.push(error),
        }
    }
    payload_paths_present.sort();
    payload_presence_warnings.sort();
    Ok(FirefoxExtensionBatchRemovalStateEvidence {
        extensions_json_sha256,
        extension_ids,
        target_extension_ids_present,
        payload_paths_present,
        payload_presence_warnings,
    })
}

fn scan_firefox_extension_batch_residue(
    profile_root: &Path,
    extension_ids: &[String],
    payload_candidates: &[PathBuf],
) -> FirefoxExtensionResidueScan {
    let mut merged = FirefoxExtensionResidueScan::default();
    let mut valid_ids = Vec::new();
    for extension_id in extension_ids {
        if valid_firefox_extension_id(extension_id) {
            valid_ids.push(extension_id.as_str());
        } else {
            merged
                .scan_warnings
                .push("extension ID is invalid; residue scan refused".into());
        }
    }
    if !valid_ids.is_empty() {
        for candidate in payload_candidates {
            match path_presence(candidate) {
                Ok(true) => merged
                    .remaining_payload_paths
                    .push(candidate.display().to_string()),
                Ok(false) => {}
                Err(error) => merged
                    .scan_warnings
                    .push(format!("payload presence could not be verified: {error}")),
            }
        }
        for file_name in [
            "extensions.json",
            "extension-settings.json",
            "extension-preferences.json",
        ] {
            let path = profile_root.join(file_name);
            match path_presence(&path) {
                Ok(true) => {}
                Ok(false) => continue,
                Err(error) => {
                    merged.scan_warnings.push(format!(
                        "residue metadata presence could not be verified: {error}"
                    ));
                    continue;
                }
            }
            if let Err(error) = ensure_unredirected_existing_file(&path, "residue metadata file") {
                merged.scan_warnings.push(error);
                continue;
            }
            merged
                .metadata_files_reviewed
                .push(path.display().to_string());
            let text = match std::fs::read_to_string(&path) {
                Ok(text) => text,
                Err(error) => {
                    merged.scan_warnings.push(format!(
                        "residue metadata {} is unreadable: {error}",
                        path.display()
                    ));
                    continue;
                }
            };
            let json = match serde_json::from_str::<serde_json::Value>(&text) {
                Ok(json) => json,
                Err(error) => {
                    merged.scan_warnings.push(format!(
                        "residue metadata {} is malformed: {error}",
                        path.display()
                    ));
                    continue;
                }
            };
            if valid_ids
                .iter()
                .any(|extension_id| json_references_extension_id(&json, extension_id))
            {
                merged
                    .metadata_reference_paths
                    .push(path.display().to_string());
            }
        }
    }
    merged.remaining_payload_paths.sort();
    merged.remaining_payload_paths.dedup();
    merged.metadata_files_reviewed.sort();
    merged.metadata_files_reviewed.dedup();
    merged.metadata_reference_paths.sort();
    merged.metadata_reference_paths.dedup();
    merged.scan_warnings.sort();
    merged.scan_warnings.dedup();
    merged
}

pub fn execute_firefox_extension_batch_removal(
    profile_root: &Path,
    extension_ids: &[String],
    expected_extensions_json_sha256: &str,
    delegate: &mut dyn FirefoxExtensionRemovalDelegate,
) -> Result<FirefoxExtensionBatchRemovalExecution, String> {
    if !profile_root.is_absolute() {
        return Err("firefox profile root must be an absolute path; removal refused".into());
    }
    ensure_unredirected_firefox_profile(profile_root)?;
    let running_before = delegate.running_firefox_processes().map_err(|error| {
        format!(
            "firefox running-process state is unavailable before mutation; removal refused: {error}"
        )
    })?;
    if running_before > 0 {
        return Err(format!(
            "firefox is running in {running_before} process(es); close it before extension removal"
        ));
    }
    let extensions_json_path = profile_root.join("extensions.json");
    ensure_unredirected_existing_file(&extensions_json_path, "extensions.json")?;
    let before_bytes = std::fs::read(&extensions_json_path)
        .map_err(|error| format!("extensions.json unreadable before mutation: {error}"))?;
    let before_hash = sha256_hex(&before_bytes);
    if before_hash != expected_extensions_json_sha256 {
        return Err(
            "extensions.json changed since approval; removal refused without new review".into(),
        );
    }
    let before_text = String::from_utf8(before_bytes)
        .map_err(|error| format!("extensions.json is not valid UTF-8: {error}"))?;
    let plan = plan_firefox_extension_batch_removal(&before_text, extension_ids)?;
    let mut candidate_paths = Vec::new();
    let mut refused_declared_paths = Vec::new();
    for removed in &plan.removed_entries {
        let candidates = firefox_extension_payload_candidates_for_entry(
            profile_root,
            &removed.extension_id,
            &removed.entry,
        );
        candidate_paths.extend(candidates.paths);
        refused_declared_paths.extend(candidates.refused_declared_paths);
    }
    candidate_paths.sort();
    candidate_paths.dedup();
    refused_declared_paths.sort();
    refused_declared_paths.dedup();
    let before = firefox_extension_batch_state_evidence(
        &before_text,
        before_hash.clone(),
        extension_ids,
        &candidate_paths,
    )?;
    for candidate in &candidate_paths {
        let present = path_presence(candidate).map_err(|error| {
            format!(
                "payload {} presence is unavailable before mutation: {error}",
                candidate.display()
            )
        })?;
        if present {
            ensure_unredirected_payload_candidate(profile_root, candidate)?;
        }
    }
    let backup = delegate.backup_extensions_json(&extensions_json_path)?;
    if sha256_hex(&backup.contents) != before_hash {
        return Err(
            "extensions.json backup bytes do not match the approved pre-mutation state; mutation refused"
                .into(),
        );
    }
    let backup_id = backup.backup_id;
    replace_extensions_json(&extensions_json_path, &plan.updated_extensions_json).map_err(
        |error| {
            format!(
                "{error}; extensions.json copy backup {backup_id} must be reviewed before retrying"
            )
        },
    )?;

    let mut payload_warnings = Vec::new();
    let mut payload_quarantine = Vec::new();
    for candidate in &candidate_paths {
        match path_presence(candidate) {
            Ok(true) => {
                if let Err(error) = ensure_unredirected_payload_candidate(profile_root, candidate) {
                    payload_warnings.push(error);
                    continue;
                }
                match delegate.quarantine_payload(candidate) {
                    Ok(payload_backup_id) => {
                        payload_quarantine.push(FirefoxExtensionPayloadQuarantine {
                            path: candidate.display().to_string(),
                            backup_id: payload_backup_id,
                        })
                    }
                    Err(error) => payload_warnings.push(format!(
                        "payload {} was not quarantined: {error}",
                        candidate.display()
                    )),
                }
            }
            Ok(false) => {}
            Err(error) => {
                payload_warnings.push(format!("payload presence could not be verified: {error}"))
            }
        }
    }

    let (running_after, running_processes_after_error) = match delegate.running_firefox_processes()
    {
        Ok(count) => (Some(count), None),
        Err(error) => (None, Some(error)),
    };
    let mut residue_review =
        scan_firefox_extension_batch_residue(profile_root, extension_ids, &candidate_paths);
    residue_review.scan_warnings.extend(payload_warnings);
    residue_review.scan_warnings.sort();
    residue_review.scan_warnings.dedup();

    let mut after = None;
    let mut verification_error = None;
    let mut metadata_removed_verified = false;
    match std::fs::read(&extensions_json_path) {
        Ok(after_bytes) => {
            let after_hash = sha256_hex(&after_bytes);
            match String::from_utf8(after_bytes) {
                Ok(after_text) => {
                    match firefox_extension_batch_state_evidence(
                        &after_text,
                        after_hash,
                        extension_ids,
                        &candidate_paths,
                    ) {
                        Ok(state) => after = Some(state),
                        Err(error) => {
                            verification_error = Some(format!(
                                "post-removal state evidence is unavailable: {error}"
                            ));
                        }
                    }
                    match verify_firefox_extension_batch_removal(&after_text, &plan) {
                        Ok(()) => metadata_removed_verified = true,
                        Err(error) => verification_error = Some(error),
                    }
                }
                Err(error) => {
                    verification_error = Some(format!(
                        "post-removal extensions.json is not valid UTF-8: {error}"
                    ));
                }
            }
        }
        Err(error) => {
            verification_error = Some(format!(
                "extensions.json unreadable after mutation: {error}"
            ));
        }
    }

    let mut completion_uncertainties = Vec::new();
    if let Some(count) = running_after.filter(|count| *count > 0) {
        completion_uncertainties.push(format!(
            "firefox started or was still running during removal in {count} process(es); browser rewrite or sync state could not be ruled out"
        ));
    }
    if let Some(error) = &running_processes_after_error {
        completion_uncertainties.push(format!(
            "firefox running-process state could not be verified after removal: {error}"
        ));
    }
    if let Some(error) = &verification_error {
        completion_uncertainties.push(format!(
            "post-removal extensions.json verification failed: {error}"
        ));
    }
    if !residue_review.remaining_payload_paths.is_empty() {
        completion_uncertainties.push(
            "payload residue remains under the approved profile extensions directory after quarantine".into(),
        );
    }
    if !residue_review.scan_warnings.is_empty() {
        completion_uncertainties
            .push("one or more payload or residue checks could not be fully verified".into());
    }
    let payload_presence_incomplete = !before.payload_presence_warnings.is_empty()
        || after
            .as_ref()
            .is_some_and(|state| !state.payload_presence_warnings.is_empty());
    if payload_presence_incomplete {
        completion_uncertainties
            .push("payload presence evidence was incomplete before or after removal".into());
    }
    completion_uncertainties.sort();
    completion_uncertainties.dedup();
    let residue_review_required =
        !residue_review.metadata_reference_paths.is_empty() || !refused_declared_paths.is_empty();
    let completion = if !completion_uncertainties.is_empty() {
        FirefoxExtensionRemovalCompletion::Uncertain
    } else if residue_review_required {
        FirefoxExtensionRemovalCompletion::VerifiedWithResidue
    } else {
        FirefoxExtensionRemovalCompletion::Verified
    };
    Ok(FirefoxExtensionBatchRemovalExecution {
        completion,
        extension_ids: extension_ids.to_vec(),
        profile_root: profile_root.display().to_string(),
        extensions_json_copy_backup_id: backup_id,
        before,
        after,
        metadata_removed_verified,
        other_extensions_unchanged: metadata_removed_verified,
        verification_error,
        residue_review,
        residue_review_required,
        payload_quarantine,
        refused_payload_paths: refused_declared_paths,
        running_processes_before: running_before,
        running_processes_after: running_after,
        running_processes_after_error,
        completion_uncertainties,
        explicit_caveats: vec![
            "Firefox Sync or enterprise policy can reinstall the extensions; synchronized state is outside this local removal guarantee".into(),
            "addonStartup.json.lz4 and prefs.js are not interpreted; residue review covers extensions.json, extension-settings.json, extension-preferences.json, and exact payload paths only".into(),
            "this is Firefox direct profile removal, not a browser-native uninstall plus residue-review workflow".into(),
        ],
        reversal: "restore extensions.json from the copy backup and restore quarantined payload files through the backup manager".into(),
    })
}

pub fn execute_firefox_extension_removal(
    profile_root: &Path,
    extension_id: &str,
    expected_extensions_json_sha256: &str,
    delegate: &mut dyn FirefoxExtensionRemovalDelegate,
) -> Result<FirefoxExtensionRemovalExecution, String> {
    if !profile_root.is_absolute() {
        return Err("firefox profile root must be an absolute path; removal refused".into());
    }
    ensure_unredirected_firefox_profile(profile_root)?;
    let running_before = delegate.running_firefox_processes().map_err(|error| {
        format!(
            "firefox running-process state is unavailable before mutation; removal refused: {error}"
        )
    })?;
    if running_before > 0 {
        return Err(format!(
            "firefox is running in {running_before} process(es); close it before extension removal"
        ));
    }
    let extensions_json_path = profile_root.join("extensions.json");
    ensure_unredirected_existing_file(&extensions_json_path, "extensions.json")?;
    let before_bytes = std::fs::read(&extensions_json_path)
        .map_err(|error| format!("extensions.json unreadable before mutation: {error}"))?;
    let before_hash = sha256_hex(&before_bytes);
    if before_hash != expected_extensions_json_sha256 {
        return Err(
            "extensions.json changed since approval; removal refused without new review".into(),
        );
    }
    let before_text = String::from_utf8(before_bytes)
        .map_err(|error| format!("extensions.json is not valid UTF-8: {error}"))?;
    let plan = plan_firefox_extension_removal(&before_text, extension_id)?;
    let candidates = firefox_extension_payload_candidates_for_entry(
        profile_root,
        extension_id,
        &plan.removed_entry,
    );
    let before = firefox_extension_state_evidence(
        &before_text,
        before_hash.clone(),
        extension_id,
        &candidates.paths,
    )?;
    for candidate in &candidates.paths {
        let present = path_presence(candidate).map_err(|error| {
            format!(
                "payload {} presence is unavailable before mutation: {error}",
                candidate.display()
            )
        })?;
        if present {
            ensure_unredirected_payload_candidate(profile_root, candidate)?;
        }
    }
    let backup = delegate.backup_extensions_json(&extensions_json_path)?;
    if sha256_hex(&backup.contents) != before_hash {
        return Err(
            "extensions.json backup bytes do not match the approved pre-mutation state; mutation refused"
                .into(),
        );
    }
    let backup_id = backup.backup_id;
    replace_extensions_json(&extensions_json_path, &plan.updated_extensions_json).map_err(
        |error| {
            format!(
                "{error}; extensions.json copy backup {backup_id} must be reviewed before retrying"
            )
        },
    )?;

    let mut payload_warnings = Vec::new();
    let mut payload_quarantine = Vec::new();
    for candidate in &candidates.paths {
        match path_presence(candidate) {
            Ok(true) => {
                if let Err(error) = ensure_unredirected_payload_candidate(profile_root, candidate) {
                    payload_warnings.push(error);
                    continue;
                }
                match delegate.quarantine_payload(candidate) {
                    Ok(payload_backup_id) => {
                        payload_quarantine.push(FirefoxExtensionPayloadQuarantine {
                            path: candidate.display().to_string(),
                            backup_id: payload_backup_id,
                        })
                    }
                    Err(error) => payload_warnings.push(format!(
                        "payload {} was not quarantined: {error}",
                        candidate.display()
                    )),
                }
            }
            Ok(false) => {}
            Err(error) => {
                payload_warnings.push(format!("payload presence could not be verified: {error}"))
            }
        }
    }

    let (running_after, running_processes_after_error) = match delegate.running_firefox_processes()
    {
        Ok(count) => (Some(count), None),
        Err(error) => (None, Some(error)),
    };
    let mut residue_review =
        scan_firefox_extension_residue(profile_root, extension_id, &candidates.paths);
    residue_review.scan_warnings.extend(payload_warnings);
    residue_review.scan_warnings.sort();
    residue_review.scan_warnings.dedup();

    let mut after = None;
    let mut verification_error = None;
    let mut metadata_removed_verified = false;
    match std::fs::read(&extensions_json_path) {
        Ok(after_bytes) => {
            let after_hash = sha256_hex(&after_bytes);
            match String::from_utf8(after_bytes) {
                Ok(after_text) => {
                    match firefox_extension_state_evidence(
                        &after_text,
                        after_hash,
                        extension_id,
                        &candidates.paths,
                    ) {
                        Ok(state) => after = Some(state),
                        Err(error) => {
                            verification_error = Some(format!(
                                "post-removal state evidence is unavailable: {error}"
                            ));
                        }
                    }
                    match verify_firefox_extension_removal(&after_text, &plan) {
                        Ok(()) => metadata_removed_verified = true,
                        Err(error) => verification_error = Some(error),
                    }
                }
                Err(error) => {
                    verification_error = Some(format!(
                        "post-removal extensions.json is not valid UTF-8: {error}"
                    ));
                }
            }
        }
        Err(error) => {
            verification_error = Some(format!(
                "extensions.json unreadable after mutation: {error}"
            ));
        }
    }

    let mut completion_uncertainties = Vec::new();
    if let Some(count) = running_after.filter(|count| *count > 0) {
        completion_uncertainties.push(format!(
            "firefox started or was still running during removal in {count} process(es); browser rewrite or sync state could not be ruled out"
        ));
    }
    if let Some(error) = &running_processes_after_error {
        completion_uncertainties.push(format!(
            "firefox running-process state could not be verified after removal: {error}"
        ));
    }
    if let Some(error) = &verification_error {
        completion_uncertainties.push(format!(
            "post-removal extensions.json verification failed: {error}"
        ));
    }
    if !residue_review.remaining_payload_paths.is_empty() {
        completion_uncertainties.push(
            "payload residue remains under the approved profile extensions directory after quarantine".into(),
        );
    }
    if !residue_review.scan_warnings.is_empty() {
        completion_uncertainties
            .push("one or more payload or residue checks could not be fully verified".into());
    }
    let payload_presence_incomplete = !before.payload_presence_warnings.is_empty()
        || after
            .as_ref()
            .is_some_and(|state| !state.payload_presence_warnings.is_empty());
    if payload_presence_incomplete {
        completion_uncertainties
            .push("payload presence evidence was incomplete before or after removal".into());
    }
    completion_uncertainties.sort();
    completion_uncertainties.dedup();
    let residue_review_required = !residue_review.metadata_reference_paths.is_empty()
        || !candidates.refused_declared_paths.is_empty();
    let completion = if !completion_uncertainties.is_empty() {
        FirefoxExtensionRemovalCompletion::Uncertain
    } else if residue_review_required {
        FirefoxExtensionRemovalCompletion::VerifiedWithResidue
    } else {
        FirefoxExtensionRemovalCompletion::Verified
    };
    Ok(FirefoxExtensionRemovalExecution {
        completion,
        extension_id: extension_id.into(),
        profile_root: profile_root.display().to_string(),
        extensions_json_copy_backup_id: backup_id,
        before,
        after,
        metadata_removed_verified,
        other_extensions_unchanged: metadata_removed_verified,
        verification_error,
        residue_review,
        residue_review_required,
        payload_quarantine,
        refused_payload_paths: candidates.refused_declared_paths,
        running_processes_before: running_before,
        running_processes_after: running_after,
        running_processes_after_error,
        completion_uncertainties,
        explicit_caveats: vec![
            "Firefox Sync or enterprise policy can reinstall the extension; synchronized state is outside this local removal guarantee".into(),
            "addonStartup.json.lz4 and prefs.js are not interpreted; residue review covers extensions.json, extension-settings.json, extension-preferences.json, and exact payload paths only".into(),
            "this is Firefox direct profile removal, not a browser-native uninstall plus residue-review workflow".into(),
        ],
        reversal: "restore extensions.json from the copy backup and restore quarantined payload files through the backup manager".into(),
    })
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
        verify_firefox_extension_removal(&plan.updated_extensions_json, &plan).unwrap();
        assert!(plan_firefox_extension_removal(&fixture, "missing@example.com").is_err());
        let system_only = serde_json::json!({"addons":[{"id":"system@example.com","type":"extension","location":"app-system-defaults"}]}).to_string();
        let refused = plan_firefox_extension_removal(&system_only, "system@example.com");
        assert!(refused.unwrap_err().contains("not a profile-owned install"));
        assert!(plan_firefox_extension_removal("not json", "x@example.com").is_err());
        assert!(plan_firefox_extension_removal(&fixture, "bad/../id").is_err());
        let tampered = plan
            .updated_extensions_json
            .replace("keep@example.com", "swapped@example.com");
        assert!(verify_firefox_extension_removal(&tampered, &plan).is_err());
        let still_present = fixture.clone();
        assert!(verify_firefox_extension_removal(&still_present, &plan).is_err());
    }

    use super::*;

    struct TestFirefoxRemovalDelegate {
        backup_root: PathBuf,
        backup_calls: usize,
        payload_backup_count: usize,
        running_counts: std::collections::VecDeque<usize>,
        running_call_count: usize,
        fail_running_calls: std::collections::BTreeSet<usize>,
        fail_backup: bool,
        corrupt_backup_bytes: bool,
        fail_payload: bool,
        tamper_extensions_json: Option<String>,
    }

    impl TestFirefoxRemovalDelegate {
        fn new(backup_root: PathBuf, running_counts: impl IntoIterator<Item = usize>) -> Self {
            Self {
                backup_root,
                backup_calls: 0,
                payload_backup_count: 0,
                running_counts: running_counts.into_iter().collect(),
                running_call_count: 0,
                fail_running_calls: std::collections::BTreeSet::new(),
                fail_backup: false,
                corrupt_backup_bytes: false,
                fail_payload: false,
                tamper_extensions_json: None,
            }
        }
    }

    impl FirefoxExtensionRemovalDelegate for TestFirefoxRemovalDelegate {
        fn backup_extensions_json(
            &mut self,
            path: &Path,
        ) -> Result<FirefoxExtensionJsonBackup, String> {
            if self.fail_backup {
                return Err("injected backup failure".into());
            }
            self.backup_calls += 1;
            std::fs::create_dir_all(&self.backup_root).map_err(|error| error.to_string())?;
            let destination = self.backup_root.join("extensions.json.copy");
            std::fs::copy(path, &destination).map_err(|error| error.to_string())?;
            let mut contents = std::fs::read(&destination).map_err(|error| error.to_string())?;
            if self.corrupt_backup_bytes {
                contents = b"corrupt backup bytes".to_vec();
            }
            Ok(FirefoxExtensionJsonBackup {
                backup_id: "test-extensions-json-copy".into(),
                contents,
            })
        }

        fn quarantine_payload(&mut self, path: &Path) -> Result<String, String> {
            if self.fail_payload {
                return Err("injected payload quarantine failure".into());
            }
            if let Some(tampered) = &self.tamper_extensions_json {
                let profile_root = path
                    .parent()
                    .and_then(Path::parent)
                    .ok_or_else(|| "test payload path has no profile root".to_string())?;
                std::fs::write(profile_root.join("extensions.json"), tampered)
                    .map_err(|error| error.to_string())?;
            }
            self.payload_backup_count += 1;
            let backup_id = format!("test-payload-backup-{}", self.payload_backup_count);
            let destination = self.backup_root.join(&backup_id);
            std::fs::create_dir_all(&self.backup_root).map_err(|error| error.to_string())?;
            if path.is_dir() {
                copy_test_tree(path, &destination)?;
                std::fs::remove_dir_all(path).map_err(|error| error.to_string())?;
            } else {
                std::fs::copy(path, &destination).map_err(|error| error.to_string())?;
                std::fs::remove_file(path).map_err(|error| error.to_string())?;
            }
            Ok(backup_id)
        }

        fn running_firefox_processes(&mut self) -> Result<usize, String> {
            self.running_call_count += 1;
            if self.fail_running_calls.contains(&self.running_call_count) {
                return Err("injected process enumeration failure".into());
            }
            Ok(self.running_counts.pop_front().unwrap_or(0))
        }
    }

    fn copy_test_tree(source: &Path, destination: &Path) -> Result<(), String> {
        std::fs::create_dir_all(destination).map_err(|error| error.to_string())?;
        for entry in std::fs::read_dir(source).map_err(|error| error.to_string())? {
            let entry = entry.map_err(|error| error.to_string())?;
            let target = destination.join(entry.file_name());
            if entry
                .file_type()
                .map_err(|error| error.to_string())?
                .is_dir()
            {
                copy_test_tree(&entry.path(), &target)?;
            } else {
                std::fs::copy(entry.path(), target).map_err(|error| error.to_string())?;
            }
        }
        Ok(())
    }

    fn firefox_fixture_text(declared_target_path: Option<String>) -> String {
        let mut target = serde_json::json!({
            "id":"remove@example.com",
            "type":"extension",
            "location":"app-profile",
            "active":true,
            "defaultLocale":{"name":"Remove Me","version":"1.0"}
        });
        if let Some(path) = declared_target_path {
            target
                .as_object_mut()
                .unwrap()
                .insert("path".into(), serde_json::Value::String(path));
        }
        serde_json::json!({
            "schemaVersion": 35,
            "addons": [
                {
                    "id":"control@example.com",
                    "type":"extension",
                    "location":"app-profile",
                    "active":true,
                    "defaultLocale":{"name":"Control","version":"2.0"},
                    "customState":{"nested":[1,2,3],"flag":true}
                },
                target,
                {
                    "id":"system@example.com",
                    "type":"extension",
                    "location":"app-profile",
                    "isSystem":true,
                    "active":true,
                    "defaultLocale":{"name":"Managed Control","version":"3.0"}
                }
            ],
            "otherBrowserState":{"schema":"unchanged","values":["a","b"]}
        })
        .to_string()
    }

    fn write_firefox_profile(root: &Path, declared_target_path: Option<String>) -> String {
        let extensions_dir = root.join("extensions");
        std::fs::create_dir_all(&extensions_dir).unwrap();
        let text = firefox_fixture_text(declared_target_path);
        std::fs::write(root.join("extensions.json"), &text).unwrap();
        std::fs::write(
            extensions_dir.join("remove@example.com.xpi"),
            b"target payload",
        )
        .unwrap();
        std::fs::write(
            extensions_dir.join("control@example.com.xpi"),
            b"control payload",
        )
        .unwrap();
        text
    }

    #[cfg(windows)]
    fn non_verbatim_canonical_path(path: PathBuf) -> PathBuf {
        let text = path.to_string_lossy();
        if let Some(rest) = text.strip_prefix(r"\\?\UNC\") {
            return PathBuf::from(format!(r"\\{rest}"));
        }
        if let Some(rest) = text.strip_prefix(r"\\?\") {
            return PathBuf::from(rest);
        }
        path
    }

    fn canonical_tempdir() -> (tempfile::TempDir, PathBuf) {
        let temp = tempfile::tempdir().unwrap();
        let root = std::fs::canonicalize(temp.path()).unwrap();
        #[cfg(windows)]
        let root = non_verbatim_canonical_path(root);
        (temp, root)
    }

    fn tree_snapshot(root: &Path) -> std::collections::BTreeMap<String, Vec<u8>> {
        fn visit(
            root: &Path,
            current: &Path,
            output: &mut std::collections::BTreeMap<String, Vec<u8>>,
        ) {
            for entry in std::fs::read_dir(current).unwrap() {
                let entry = entry.unwrap();
                let path = entry.path();
                if entry.file_type().unwrap().is_dir() {
                    visit(root, &path, output);
                } else {
                    output.insert(
                        path.strip_prefix(root)
                            .unwrap()
                            .to_string_lossy()
                            .replace(std::path::MAIN_SEPARATOR, "/"),
                        std::fs::read(&path).unwrap(),
                    );
                }
            }
        }
        let mut output = std::collections::BTreeMap::new();
        visit(root, root, &mut output);
        output
    }

    #[test]
    fn removal_assessment_separates_direct_removal_uninstall_residue_and_policy_refusal() {
        let record =
            |browser: BrowserKind, managed: bool, location: Option<&str>| BrowserExtension {
                stable_id: "browser|profile|extension".into(),
                browser,
                profile_id: "profile".into(),
                profile_name: None,
                extension_id: "extension".into(),
                name: None,
                version: None,
                enabled: true,
                managed_or_policy: managed,
                install_location: location.map(str::to_string),
                path: None,
            };
        let firefox = assess_browser_extension_removal(&record(
            BrowserKind::Firefox,
            false,
            Some("app-profile"),
        ));
        assert_eq!(
            firefox.workflow,
            BrowserExtensionRemovalWorkflow::DirectRemoval
        );
        assert_eq!(firefox.support, BrowserExtensionRemovalSupport::Implemented);

        let managed = assess_browser_extension_removal(&record(
            BrowserKind::Firefox,
            true,
            Some("app-profile"),
        ));
        assert_eq!(
            managed.support,
            BrowserExtensionRemovalSupport::RefusedManagedOrPolicy
        );

        let edge = assess_browser_extension_removal(&record(BrowserKind::Edge, false, Some("1")));
        assert_eq!(
            edge.workflow,
            BrowserExtensionRemovalWorkflow::UninstallPlusResidueReview
        );
        assert_eq!(edge.support, BrowserExtensionRemovalSupport::Unsupported);

        let chrome =
            assess_browser_extension_removal(&record(BrowserKind::Chrome, false, Some("1")));
        assert_eq!(
            chrome.workflow,
            BrowserExtensionRemovalWorkflow::DirectRemoval
        );
        assert_eq!(chrome.support, BrowserExtensionRemovalSupport::Unsupported);
    }

    #[test]
    fn firefox_removal_execution_verifies_exact_profile_isolation_and_before_after_state() {
        let (_temp, temp_root) = canonical_tempdir();
        let selected_profile = temp_root.join("profile-a");
        let other_profile = temp_root.join("profile-b");
        let selected_text = write_firefox_profile(&selected_profile, None);
        write_firefox_profile(&other_profile, None);
        let inventory = inventory_browser_profiles(&[
            BrowserProfileRoot {
                browser: BrowserKind::Firefox,
                profile_id: "profile-a".into(),
                profile_name: Some("Same display name".into()),
                root: selected_profile.clone(),
                cache_root: None,
            },
            BrowserProfileRoot {
                browser: BrowserKind::Firefox,
                profile_id: "profile-b".into(),
                profile_name: Some("Same display name".into()),
                root: other_profile.clone(),
                cache_root: None,
            },
        ]);
        assert!(inventory.issues.is_empty());
        let selected_record = inventory
            .extensions
            .iter()
            .find(|extension| {
                extension.profile_id == "profile-a"
                    && extension.extension_id == "remove@example.com"
            })
            .unwrap();
        let other_record = inventory
            .extensions
            .iter()
            .find(|extension| {
                extension.profile_id == "profile-b"
                    && extension.extension_id == "remove@example.com"
            })
            .unwrap();
        assert_ne!(selected_record.stable_id, other_record.stable_id);
        assert_eq!(
            selected_record.profile_name.as_deref(),
            Some("Same display name")
        );
        assert_eq!(
            other_record.profile_name.as_deref(),
            Some("Same display name")
        );
        let other_before = tree_snapshot(&other_profile);
        let mut delegate = TestFirefoxRemovalDelegate::new(temp_root.join("vault"), [0, 0]);
        let outcome = execute_firefox_extension_removal(
            &selected_profile,
            "remove@example.com",
            &sha256_hex(selected_text.as_bytes()),
            &mut delegate,
        )
        .unwrap();

        assert_eq!(
            outcome.completion,
            FirefoxExtensionRemovalCompletion::Verified
        );
        assert_eq!(
            serde_json::to_value(&outcome.completion).unwrap(),
            serde_json::json!("verified")
        );
        assert!(outcome.metadata_removed_verified);
        assert!(outcome.other_extensions_unchanged);
        assert_eq!(outcome.verification_error, None);
        assert!(outcome.completion_uncertainties.is_empty());
        assert!(outcome.before.target_present);
        assert_eq!(
            outcome.after.as_ref().map(|state| state.target_present),
            Some(false)
        );
        assert_ne!(
            outcome.before.extensions_json_sha256,
            outcome
                .after
                .as_ref()
                .map(|state| state.extensions_json_sha256.as_str())
                .unwrap_or_default()
        );
        assert_eq!(outcome.payload_quarantine.len(), 1);
        assert!(!outcome.residue_review.requires_review());
        assert_eq!(
            std::fs::read(temp_root.join("vault").join("extensions.json.copy")).unwrap(),
            selected_text.as_bytes()
        );
        assert_eq!(
            std::fs::read(temp_root.join("vault").join("test-payload-backup-1")).unwrap(),
            b"target payload"
        );
        assert!(
            !selected_profile
                .join("extensions")
                .join("remove@example.com.xpi")
                .exists()
        );
        assert!(
            selected_profile
                .join("extensions")
                .join("control@example.com.xpi")
                .exists()
        );
        assert_eq!(tree_snapshot(&other_profile), other_before);

        let after_text = std::fs::read_to_string(selected_profile.join("extensions.json")).unwrap();
        let plan = plan_firefox_extension_removal(&selected_text, "remove@example.com").unwrap();
        verify_firefox_extension_removal(&after_text, &plan).unwrap();
        assert_eq!(
            plan.remaining_extension_ids,
            vec!["control@example.com", "system@example.com"]
        );
        assert!(
            outcome
                .explicit_caveats
                .iter()
                .any(|caveat| caveat.contains("Firefox Sync"))
        );
    }

    #[test]
    fn firefox_removal_quarantines_both_packed_and_unpacked_payload_forms() {
        let (_temp, temp_root) = canonical_tempdir();
        let profile = temp_root.join("profile");
        let text = write_firefox_profile(&profile, None);
        let unpacked = profile.join("extensions").join("remove@example.com");
        std::fs::create_dir_all(&unpacked).unwrap();
        std::fs::write(unpacked.join("manifest.json"), b"unpacked manifest").unwrap();
        let mut delegate = TestFirefoxRemovalDelegate::new(temp_root.join("vault"), [0, 0]);

        let outcome = execute_firefox_extension_removal(
            &profile,
            "remove@example.com",
            &sha256_hex(text.as_bytes()),
            &mut delegate,
        )
        .unwrap();

        assert_eq!(
            outcome.completion,
            FirefoxExtensionRemovalCompletion::Verified
        );
        assert_eq!(outcome.payload_quarantine.len(), 2);
        assert!(
            !profile
                .join("extensions")
                .join("remove@example.com.xpi")
                .exists()
        );
        assert!(!unpacked.exists());
        assert!(
            profile
                .join("extensions")
                .join("control@example.com.xpi")
                .exists()
        );
    }

    fn write_firefox_batch_profile(root: &Path) -> String {
        let extensions_dir = root.join("extensions");
        std::fs::create_dir_all(&extensions_dir).unwrap();
        let text = serde_json::json!({
            "schemaVersion": 35,
            "addons": [
                {
                    "id":"one@example.com",
                    "type":"extension",
                    "location":"app-profile",
                    "active":true,
                    "path":"extensions/one@example.com.xpi",
                    "defaultLocale":{"name":"One","version":"1.0"}
                },
                {
                    "id":"control@example.com",
                    "type":"extension",
                    "location":"app-profile",
                    "active":true,
                    "path":"extensions/control@example.com.xpi",
                    "defaultLocale":{"name":"Control","version":"2.0"},
                    "customState":{"nested":[1,2,3],"flag":true}
                },
                {
                    "id":"two@example.com",
                    "type":"extension",
                    "location":"app-profile",
                    "active":true,
                    "path":"extensions/two@example.com.xpi",
                    "defaultLocale":{"name":"Two","version":"1.0"}
                }
            ],
            "otherBrowserState":{"schema":"unchanged","values":["a","b"]}
        })
        .to_string();
        std::fs::write(root.join("extensions.json"), &text).unwrap();
        for (id, payload) in [
            ("one@example.com", b"one payload".as_slice()),
            ("two@example.com", b"two payload".as_slice()),
            ("control@example.com", b"control payload".as_slice()),
        ] {
            std::fs::write(extensions_dir.join(format!("{id}.xpi")), payload).unwrap();
        }
        text
    }

    #[test]
    fn firefox_batch_removal_execution_rewrites_metadata_once_and_preserves_controls() {
        let (_temp, temp_root) = canonical_tempdir();
        let profile = temp_root.join("profile");
        let text = write_firefox_batch_profile(&profile);
        let ids = vec!["one@example.com".to_string(), "two@example.com".to_string()];
        let control_payload = profile.join("extensions").join("control@example.com.xpi");
        let control_before = std::fs::read(&control_payload).unwrap();
        let mut delegate = TestFirefoxRemovalDelegate::new(temp_root.join("vault"), [0, 0]);

        let outcome = execute_firefox_extension_batch_removal(
            &profile,
            &ids,
            &sha256_hex(text.as_bytes()),
            &mut delegate,
        )
        .unwrap();

        assert_eq!(
            outcome.completion,
            FirefoxExtensionRemovalCompletion::Verified
        );
        assert!(outcome.metadata_removed_verified);
        assert!(outcome.other_extensions_unchanged);
        assert_eq!(outcome.extension_ids, ids);
        assert_eq!(
            outcome.before.target_extension_ids_present,
            vec!["one@example.com".to_string(), "two@example.com".to_string()]
        );
        assert_eq!(
            outcome
                .after
                .as_ref()
                .map(|state| state.target_extension_ids_present.clone()),
            Some(Vec::new())
        );
        assert_eq!(delegate.backup_calls, 1);
        assert_eq!(delegate.payload_backup_count, 2);
        assert_eq!(outcome.payload_quarantine.len(), 2);
        let after_text = std::fs::read_to_string(profile.join("extensions.json")).unwrap();
        let after_json: serde_json::Value = serde_json::from_str(&after_text).unwrap();
        let remaining_ids = after_json["addons"]
            .as_array()
            .unwrap()
            .iter()
            .filter_map(|addon| addon["id"].as_str())
            .collect::<Vec<_>>();
        assert_eq!(remaining_ids, vec!["control@example.com"]);
        assert!(after_text.contains("otherBrowserState"));
        assert!(
            !profile
                .join("extensions")
                .join("one@example.com.xpi")
                .exists()
        );
        assert!(
            !profile
                .join("extensions")
                .join("two@example.com.xpi")
                .exists()
        );
        assert_eq!(std::fs::read(&control_payload).unwrap(), control_before);
    }

    #[test]
    fn firefox_batch_removal_rejects_changed_metadata_before_backup_or_mutation() {
        let (_temp, temp_root) = canonical_tempdir();
        let profile = temp_root.join("profile");
        write_firefox_batch_profile(&profile);
        let original_tree = tree_snapshot(&profile);
        let ids = vec!["one@example.com".to_string(), "two@example.com".to_string()];
        let mut delegate = TestFirefoxRemovalDelegate::new(temp_root.join("vault"), [0, 0]);

        let error = execute_firefox_extension_batch_removal(
            &profile,
            &ids,
            &sha256_hex(b"wrong approved metadata"),
            &mut delegate,
        )
        .unwrap_err();

        assert!(error.contains("changed since approval"));
        assert_eq!(tree_snapshot(&profile), original_tree);
        assert_eq!(delegate.backup_calls, 0);
        assert_eq!(delegate.payload_backup_count, 0);
    }

    #[test]
    fn firefox_removal_refuses_noncanonical_or_redirected_profile_before_mutation() {
        let (_temp, temp_root) = canonical_tempdir();
        let profile = temp_root.join("profile");
        let text = write_firefox_profile(&profile, None);
        let original_tree = tree_snapshot(&profile);
        let noncanonical = temp_root.join("profile").join("..").join("profile");
        let mut delegate = TestFirefoxRemovalDelegate::new(temp_root.join("vault"), [0, 0]);

        let error = execute_firefox_extension_removal(
            &noncanonical,
            "remove@example.com",
            &sha256_hex(text.as_bytes()),
            &mut delegate,
        )
        .unwrap_err();

        assert!(error.contains("redirected or non-canonical"));
        assert_eq!(tree_snapshot(&profile), original_tree);
        assert_eq!(delegate.backup_calls, 0);
    }

    #[cfg(windows)]
    #[test]
    fn firefox_removal_refuses_junctioned_profile_root_before_mutation() {
        let (_temp, temp_root) = canonical_tempdir();
        let target_profile = temp_root.join("target-profile");
        let text = write_firefox_profile(&target_profile, None);
        let original_tree = tree_snapshot(&target_profile);
        let junction_profile = temp_root.join("junction-profile");
        let output = std::process::Command::new("cmd")
            .args(["/c", "mklink", "/J"])
            .arg(&junction_profile)
            .arg(&target_profile)
            .output()
            .unwrap();
        assert!(
            output.status.success(),
            "mklink /J failed: {}",
            String::from_utf8_lossy(&output.stderr)
        );
        let mut delegate = TestFirefoxRemovalDelegate::new(temp_root.join("vault"), [0, 0]);

        let error = execute_firefox_extension_removal(
            &junction_profile,
            "remove@example.com",
            &sha256_hex(text.as_bytes()),
            &mut delegate,
        )
        .unwrap_err();

        assert!(error.contains("firefox profile root"), "{error}");
        assert!(
            error.contains("redirected") || error.contains("unredirected"),
            "{error}"
        );
        assert_eq!(tree_snapshot(&target_profile), original_tree);
        assert_eq!(delegate.backup_calls, 0);
    }

    #[cfg(unix)]
    #[test]
    fn firefox_removal_refuses_redirected_payload_before_mutation() {
        let (_temp, temp_root) = canonical_tempdir();
        let profile = temp_root.join("profile");
        let text = write_firefox_profile(&profile, None);
        let outside = temp_root.join("outside-payload.xpi");
        std::fs::write(&outside, b"outside payload").unwrap();
        let payload_link = profile.join("extensions").join("remove@example.com.xpi");
        std::fs::remove_file(&payload_link).unwrap();
        std::os::unix::fs::symlink(&outside, &payload_link).unwrap();
        let original_tree = tree_snapshot(&profile);
        let mut delegate = TestFirefoxRemovalDelegate::new(temp_root.join("vault"), [0, 0]);

        let error = execute_firefox_extension_removal(
            &profile,
            "remove@example.com",
            &sha256_hex(text.as_bytes()),
            &mut delegate,
        )
        .unwrap_err();

        assert!(error.contains("link, junction, or non-canonical"));
        assert_eq!(tree_snapshot(&profile), original_tree);
        assert_eq!(std::fs::read(&outside).unwrap(), b"outside payload");
        assert_eq!(delegate.backup_calls, 0);
    }

    #[cfg(unix)]
    #[test]
    fn firefox_removal_refuses_redirected_extensions_json_before_mutation() {
        let (_temp, temp_root) = canonical_tempdir();
        let profile = temp_root.join("profile");
        let text = write_firefox_profile(&profile, None);
        let outside = temp_root.join("outside-extensions.json");
        std::fs::write(&outside, &text).unwrap();
        let metadata_link = profile.join("extensions.json");
        std::fs::remove_file(&metadata_link).unwrap();
        std::os::unix::fs::symlink(&outside, &metadata_link).unwrap();
        let original_tree = tree_snapshot(&profile);
        let mut delegate = TestFirefoxRemovalDelegate::new(temp_root.join("vault"), [0, 0]);

        let error = execute_firefox_extension_removal(
            &profile,
            "remove@example.com",
            &sha256_hex(text.as_bytes()),
            &mut delegate,
        )
        .unwrap_err();

        assert!(error.contains("extensions.json"));
        assert!(error.contains("unredirected") || error.contains("non-canonical"));
        assert_eq!(tree_snapshot(&profile), original_tree);
        assert_eq!(std::fs::read_to_string(&outside).unwrap(), text);
        assert_eq!(delegate.backup_calls, 0);
    }

    #[cfg(unix)]
    #[test]
    fn firefox_staging_file_is_created_without_following_a_preexisting_link() {
        let (_temp, temp_root) = canonical_tempdir();
        let profile = temp_root.join("profile");
        let text = write_firefox_profile(&profile, None);
        let outside = temp_root.join("outside-staging-target.json");
        std::fs::write(&outside, b"outside must survive").unwrap();
        std::os::unix::fs::symlink(&outside, profile.join(".wcleaner-extensions.json.tmp"))
            .unwrap();
        let mut delegate = TestFirefoxRemovalDelegate::new(temp_root.join("vault"), [0, 0]);

        let outcome = execute_firefox_extension_removal(
            &profile,
            "remove@example.com",
            &sha256_hex(text.as_bytes()),
            &mut delegate,
        )
        .unwrap();

        assert_eq!(
            outcome.completion,
            FirefoxExtensionRemovalCompletion::Verified
        );
        assert_eq!(std::fs::read(&outside).unwrap(), b"outside must survive");
        assert!(
            std::fs::symlink_metadata(profile.join(".wcleaner-extensions.json.tmp"))
                .unwrap()
                .file_type()
                .is_symlink()
        );
    }

    #[test]
    fn firefox_removal_refuses_managed_targets_before_mutation() {
        let (_temp, temp_root) = canonical_tempdir();
        let profile = temp_root.join("profile");
        std::fs::create_dir_all(profile.join("extensions")).unwrap();
        let text = serde_json::json!({
            "schemaVersion":35,
            "addons":[{"id":"managed@example.com","type":"extension","location":"app-profile","isSystem":true}]
        })
        .to_string();
        std::fs::write(profile.join("extensions.json"), &text).unwrap();
        std::fs::write(
            profile.join("extensions").join("managed@example.com.xpi"),
            b"managed payload",
        )
        .unwrap();
        let mut delegate = TestFirefoxRemovalDelegate::new(temp_root.join("vault"), [0, 0]);
        let error = execute_firefox_extension_removal(
            &profile,
            "managed@example.com",
            &sha256_hex(text.as_bytes()),
            &mut delegate,
        )
        .unwrap_err();
        assert!(error.contains("managed/system-controlled"));
        assert_eq!(
            std::fs::read_to_string(profile.join("extensions.json")).unwrap(),
            text
        );
        assert!(
            profile
                .join("extensions")
                .join("managed@example.com.xpi")
                .exists()
        );
        assert_eq!(delegate.backup_calls, 0);
    }

    #[test]
    fn firefox_removal_rejects_changed_hash_backup_failure_and_traversal_ids_before_mutation() {
        let (_temp, temp_root) = canonical_tempdir();
        let profile = temp_root.join("profile");
        let text = write_firefox_profile(&profile, None);
        let original_tree = tree_snapshot(&profile);
        let mut delegate = TestFirefoxRemovalDelegate::new(temp_root.join("vault"), [0, 0]);
        let changed = execute_firefox_extension_removal(
            &profile,
            "remove@example.com",
            &sha256_hex(b"wrong"),
            &mut delegate,
        )
        .unwrap_err();
        assert!(changed.contains("changed since approval"));
        assert_eq!(tree_snapshot(&profile), original_tree);
        assert_eq!(delegate.backup_calls, 0);

        let traversal = execute_firefox_extension_removal(
            &profile,
            "..",
            &sha256_hex(text.as_bytes()),
            &mut delegate,
        )
        .unwrap_err();
        assert!(traversal.contains("path component"));
        assert_eq!(tree_snapshot(&profile), original_tree);
        assert_eq!(delegate.backup_calls, 0);

        delegate.fail_backup = true;
        delegate.running_counts.extend([0, 0]);
        let backup_failure = execute_firefox_extension_removal(
            &profile,
            "remove@example.com",
            &sha256_hex(text.as_bytes()),
            &mut delegate,
        )
        .unwrap_err();
        assert!(backup_failure.contains("injected backup failure"));
        assert_eq!(tree_snapshot(&profile), original_tree);

        delegate.fail_backup = false;
        delegate.corrupt_backup_bytes = true;
        delegate.running_counts.extend([0, 0]);
        let backup_mismatch = execute_firefox_extension_removal(
            &profile,
            "remove@example.com",
            &sha256_hex(text.as_bytes()),
            &mut delegate,
        )
        .unwrap_err();
        assert!(backup_mismatch.contains("backup bytes do not match"));
        assert_eq!(tree_snapshot(&profile), original_tree);
    }

    #[test]
    fn firefox_payload_quarantine_failure_is_reported_as_uncertain_not_success() {
        let (_temp, temp_root) = canonical_tempdir();
        let profile = temp_root.join("profile");
        let text = write_firefox_profile(&profile, None);
        let original_tree = tree_snapshot(&profile);
        let mut delegate = TestFirefoxRemovalDelegate::new(temp_root.join("vault"), [0, 0]);
        delegate.fail_payload = true;
        let outcome = execute_firefox_extension_removal(
            &profile,
            "remove@example.com",
            &sha256_hex(text.as_bytes()),
            &mut delegate,
        )
        .unwrap();
        assert_eq!(
            outcome.completion,
            FirefoxExtensionRemovalCompletion::Uncertain
        );
        assert!(outcome.metadata_removed_verified);
        assert!(
            outcome
                .completion_uncertainties
                .iter()
                .any(|uncertainty| uncertainty.contains("payload residue remains"))
        );
        assert!(
            outcome
                .residue_review
                .scan_warnings
                .iter()
                .any(|warning| warning.contains("injected payload quarantine failure"))
        );
        assert!(
            profile
                .join("extensions")
                .join("remove@example.com.xpi")
                .exists()
        );

        let backup_bytes =
            std::fs::read(temp_root.join("vault").join("extensions.json.copy")).unwrap();
        std::fs::write(profile.join("extensions.json"), backup_bytes).unwrap();
        assert_eq!(tree_snapshot(&profile), original_tree);
    }

    #[test]
    fn firefox_extension_metadata_references_are_reported_for_separate_residue_review() {
        let (_temp, temp_root) = canonical_tempdir();
        let profile = temp_root.join("profile");
        let text = write_firefox_profile(&profile, None);
        let preferences = serde_json::json!({
            "remove@example.com":{"permissions":["internal:privateBrowsingAllowed"],"origins":[]},
            "control@example.com":{"permissions":[],"origins":[]}
        })
        .to_string();
        let settings = serde_json::json!({
            "prefs":{
                "browser.uiCustomization.state":{
                    "precedenceList":[{"id":"remove@example.com","value":"removed"}],
                    "other":{"id":"control@example.com","value":"kept"}
                }
            }
        })
        .to_string();
        std::fs::write(profile.join("extension-preferences.json"), &preferences).unwrap();
        std::fs::write(profile.join("extension-settings.json"), &settings).unwrap();
        let mut delegate = TestFirefoxRemovalDelegate::new(temp_root.join("vault"), [0, 0]);
        let outcome = execute_firefox_extension_removal(
            &profile,
            "remove@example.com",
            &sha256_hex(text.as_bytes()),
            &mut delegate,
        )
        .unwrap();
        assert_eq!(
            outcome.completion,
            FirefoxExtensionRemovalCompletion::VerifiedWithResidue
        );
        assert!(outcome.metadata_removed_verified);
        assert!(outcome.completion_uncertainties.is_empty());
        assert!(outcome.residue_review_required);
        assert_eq!(outcome.residue_review.metadata_reference_paths.len(), 2);
        assert_eq!(
            std::fs::read_to_string(profile.join("extension-preferences.json")).unwrap(),
            preferences
        );
        assert_eq!(
            std::fs::read_to_string(profile.join("extension-settings.json")).unwrap(),
            settings
        );
    }

    #[test]
    fn firefox_post_mutation_tampering_is_uncertain_and_not_reported_as_verified() {
        let (_temp, temp_root) = canonical_tempdir();
        let profile = temp_root.join("profile");
        let text = write_firefox_profile(&profile, None);
        let tampered = serde_json::json!({
            "schemaVersion":35,
            "addons":[{"id":"swapped@example.com","type":"extension","location":"app-profile"}],
            "otherBrowserState":{"schema":"changed"}
        })
        .to_string();
        let mut delegate = TestFirefoxRemovalDelegate::new(temp_root.join("vault"), [0, 0]);
        delegate.tamper_extensions_json = Some(tampered);
        let outcome = execute_firefox_extension_removal(
            &profile,
            "remove@example.com",
            &sha256_hex(text.as_bytes()),
            &mut delegate,
        )
        .unwrap();
        assert_eq!(
            outcome.completion,
            FirefoxExtensionRemovalCompletion::Uncertain
        );
        assert!(!outcome.metadata_removed_verified);
        assert!(
            outcome
                .verification_error
                .as_deref()
                .is_some_and(|error| error.contains("differs from the approved exact result"))
        );
        assert!(
            outcome
                .completion_uncertainties
                .iter()
                .any(|uncertainty| uncertainty.contains("verification failed"))
        );
    }

    #[test]
    fn firefox_running_browser_blocks_or_marks_completion_uncertain() {
        let (_temp, temp_root) = canonical_tempdir();
        let blocked_profile = temp_root.join("blocked");
        let blocked_text = write_firefox_profile(&blocked_profile, None);
        let blocked_before = tree_snapshot(&blocked_profile);
        let mut blocked_delegate =
            TestFirefoxRemovalDelegate::new(temp_root.join("vault-blocked"), [1]);
        let error = execute_firefox_extension_removal(
            &blocked_profile,
            "remove@example.com",
            &sha256_hex(blocked_text.as_bytes()),
            &mut blocked_delegate,
        )
        .unwrap_err();
        assert!(error.contains("firefox is running"));
        assert_eq!(tree_snapshot(&blocked_profile), blocked_before);

        let uncertain_profile = temp_root.join("uncertain");
        let uncertain_text = write_firefox_profile(&uncertain_profile, None);
        let mut delegate = TestFirefoxRemovalDelegate::new(temp_root.join("vault"), [0, 2]);
        let outcome = execute_firefox_extension_removal(
            &uncertain_profile,
            "remove@example.com",
            &sha256_hex(uncertain_text.as_bytes()),
            &mut delegate,
        )
        .unwrap();
        assert_eq!(
            outcome.completion,
            FirefoxExtensionRemovalCompletion::Uncertain
        );
        assert_eq!(outcome.running_processes_after, Some(2));
        assert!(
            outcome
                .completion_uncertainties
                .iter()
                .any(|uncertainty| uncertainty.contains("firefox started or was still running"))
        );

        let unavailable_before_profile = temp_root.join("unavailable-before");
        let unavailable_before_text = write_firefox_profile(&unavailable_before_profile, None);
        let unavailable_before_tree = tree_snapshot(&unavailable_before_profile);
        let mut unavailable_before_delegate =
            TestFirefoxRemovalDelegate::new(temp_root.join("vault-unavailable-before"), [0, 0]);
        unavailable_before_delegate.fail_running_calls.insert(1);
        let error = execute_firefox_extension_removal(
            &unavailable_before_profile,
            "remove@example.com",
            &sha256_hex(unavailable_before_text.as_bytes()),
            &mut unavailable_before_delegate,
        )
        .unwrap_err();
        assert!(error.contains("running-process state is unavailable before mutation"));
        assert_eq!(
            tree_snapshot(&unavailable_before_profile),
            unavailable_before_tree
        );

        let unavailable_after_profile = temp_root.join("unavailable-after");
        let unavailable_after_text = write_firefox_profile(&unavailable_after_profile, None);
        let mut unavailable_after_delegate =
            TestFirefoxRemovalDelegate::new(temp_root.join("vault-unavailable-after"), [0, 0]);
        unavailable_after_delegate.fail_running_calls.insert(2);
        let outcome = execute_firefox_extension_removal(
            &unavailable_after_profile,
            "remove@example.com",
            &sha256_hex(unavailable_after_text.as_bytes()),
            &mut unavailable_after_delegate,
        )
        .unwrap();
        assert_eq!(
            outcome.completion,
            FirefoxExtensionRemovalCompletion::Uncertain
        );
        assert_eq!(outcome.running_processes_after, None);
        assert_eq!(
            outcome.running_processes_after_error.as_deref(),
            Some("injected process enumeration failure")
        );
        assert!(
            outcome
                .completion_uncertainties
                .iter()
                .any(|uncertainty| uncertainty.contains("could not be verified after removal"))
        );
    }

    #[test]
    fn firefox_declared_payload_paths_must_stay_inside_the_profile_extensions_directory() {
        let temp = tempfile::tempdir().unwrap();
        let profile = temp.path().join("profile");
        let inside = profile.join("extensions").join("special.xpi");
        let outside = temp.path().join("outside.xpi");
        let entry = serde_json::json!({
            "path": inside.display().to_string()
        });
        let candidates =
            firefox_extension_payload_candidates_for_entry(&profile, "remove@example.com", &entry);
        assert!(candidates.paths.contains(&inside));
        assert!(candidates.refused_declared_paths.is_empty());

        let entry = serde_json::json!({
            "path": outside.display().to_string()
        });
        let candidates =
            firefox_extension_payload_candidates_for_entry(&profile, "remove@example.com", &entry);
        assert!(!candidates.paths.contains(&outside));
        assert_eq!(candidates.refused_declared_paths.len(), 1);

        let entry = serde_json::json!({"path":"extensions/relative.xpi"});
        let candidates =
            firefox_extension_payload_candidates_for_entry(&profile, "remove@example.com", &entry);
        assert!(
            candidates
                .paths
                .contains(&profile.join("extensions").join("relative.xpi"))
        );

        let entry = serde_json::json!({"path":"extensions/../outside.xpi"});
        let candidates =
            firefox_extension_payload_candidates_for_entry(&profile, "remove@example.com", &entry);
        assert_eq!(candidates.refused_declared_paths.len(), 1);
    }

    fn chromium_root(root: &Path, profile_id: &str) -> BrowserProfileRoot {
        BrowserProfileRoot {
            browser: BrowserKind::Chrome,
            profile_id: profile_id.into(),
            profile_name: Some("Same Name".into()),
            root: root.to_path_buf(),
            cache_root: None,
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
            cache_root: None,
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
                cache_root: None,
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
                cache_root: None,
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
            cache_root: None,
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
                cache_root: None,
            },
            BrowserProfileRoot {
                browser: BrowserKind::Firefox,
                profile_id: "bad-entry".into(),
                profile_name: Some("Same Name".into()),
                root: firefox_bad_entry,
                cache_root: None,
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
                cache_root: None,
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
