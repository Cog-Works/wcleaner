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

pub fn inventory_browser_profiles(roots: &[BrowserProfileRoot]) -> BrowserInventoryReport {
    let mut report = BrowserInventoryReport::default();
    for root in roots {
        let mut profile_report = match root.browser {
            BrowserKind::Chrome | BrowserKind::Edge | BrowserKind::Opera => {
                inventory_chromium_profile(root)
            }
            BrowserKind::Firefox => inventory_firefox_profile(root),
            BrowserKind::InternetExplorer => {
                let mut report = BrowserInventoryReport::default();
                report.issues.push(BrowserInventoryIssue {
                    profile_id: root.profile_id.clone(),
                    path: root.root.clone(),
                    detail: "legacy Internet Explorer inventory is not implemented".into(),
                });
                report
            }
        };
        report.extensions.append(&mut profile_report.extensions);
        report.issues.append(&mut profile_report.issues);
    }
    report.extensions.sort_by(|left, right| {
        left.stable_id
            .cmp(&right.stable_id)
            .then(left.extension_id.cmp(&right.extension_id))
    });
    report.issues.sort_by(|left, right| {
        left.profile_id
            .cmp(&right.profile_id)
            .then(left.path.cmp(&right.path))
            .then(left.detail.cmp(&right.detail))
    });
    report
}

fn inventory_chromium_profile(root: &BrowserProfileRoot) -> BrowserInventoryReport {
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
    let text = match std::fs::read_to_string(&preferences_path) {
        Ok(text) => text,
        Err(error) => {
            report.issues.push(issue(
                root,
                &preferences_path,
                &format!("preferences unavailable: {error}"),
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
    let Some(settings) = json
        .get("extensions")
        .and_then(|value| value.get("settings"))
        .and_then(|value| value.as_object())
    else {
        return report;
    };
    for (extension_id, entry) in settings {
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
        let manifest = entry.get("manifest").cloned().or_else(|| {
            path.as_ref()
                .and_then(|path| read_chromium_manifest(root, path, &mut report))
        });
        let (name, version) = chromium_manifest_metadata(manifest.as_ref(), path.as_deref());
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

fn read_chromium_manifest(
    root: &BrowserProfileRoot,
    extension_root: &Path,
    report: &mut BrowserInventoryReport,
) -> Option<serde_json::Value> {
    let path = extension_root.join("manifest.json");
    match std::fs::read_to_string(&path) {
        Ok(text) => match serde_json::from_str(&text) {
            Ok(json) => Some(json),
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
                &format!("extension manifest unavailable: {error}"),
            ));
            None
        }
    }
}

fn chromium_manifest_metadata(
    manifest: Option<&serde_json::Value>,
    extension_root: Option<&Path>,
) -> (Option<String>, Option<String>) {
    let Some(manifest) = manifest else {
        return (None, None);
    };
    let raw_name = manifest
        .get("name")
        .and_then(|value| value.as_str())
        .map(str::to_string);
    let name = raw_name.map(|name| resolve_chromium_message(manifest, extension_root, &name));
    let version = manifest
        .get("version")
        .and_then(|value| value.as_str())
        .map(str::to_string);
    (name, version)
}

fn resolve_chromium_message(
    manifest: &serde_json::Value,
    extension_root: Option<&Path>,
    value: &str,
) -> String {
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
    let messages_path = extension_root
        .join("_locales")
        .join(locale)
        .join("messages.json");
    let Ok(text) = std::fs::read_to_string(messages_path) else {
        return value.to_string();
    };
    let Ok(json) = serde_json::from_str::<serde_json::Value>(&text) else {
        return value.to_string();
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

fn inventory_firefox_profile(root: &BrowserProfileRoot) -> BrowserInventoryReport {
    let mut report = BrowserInventoryReport::default();
    if !root.root.is_dir() {
        report
            .issues
            .push(issue(root, &root.root, "profile root is missing"));
        return report;
    }
    let path = root.root.join("extensions.json");
    let text = match std::fs::read_to_string(&path) {
        Ok(text) => text,
        Err(error) => {
            report.issues.push(issue(
                root,
                &path,
                &format!("extensions inventory unavailable: {error}"),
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
    let Some(addons) = json.get("addons").and_then(|value| value.as_array()) else {
        return report;
    };
    for addon in addons {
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
}
