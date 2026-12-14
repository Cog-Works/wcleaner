#![cfg(windows)]

use std::path::Path;
use std::process::Command;

fn write_current_opera_fixture(
    local: &Path,
    roaming: &Path,
) -> (std::path::PathBuf, std::path::PathBuf) {
    let profile = roaming
        .join("Opera Software")
        .join("Opera Stable")
        .join("Default");
    let local_profile = local
        .join("Opera Software")
        .join("Opera Stable")
        .join("Default");
    let cache = local_profile.join("Cache");
    std::fs::create_dir_all(profile.join("Network")).unwrap();
    std::fs::create_dir_all(cache.join("Cache_Data")).unwrap();
    std::fs::write(profile.join("Preferences"), b"{}").unwrap();
    std::fs::write(profile.join("History"), b"history-impact").unwrap();
    std::fs::write(profile.join("Bookmarks"), b"bookmarks-control").unwrap();
    std::fs::write(profile.join("Login Data"), b"login-control").unwrap();
    std::fs::write(profile.join("Network").join("Cookies"), b"cookies-control").unwrap();
    std::fs::write(cache.join("index"), b"cache-index").unwrap();
    std::fs::write(cache.join("Cache_Data").join("data"), b"cache-data").unwrap();
    (profile, cache)
}

fn write_firefox_fixture(local: &Path, roaming: &Path) -> (std::path::PathBuf, std::path::PathBuf) {
    let profile = roaming
        .join("Mozilla")
        .join("Firefox")
        .join("Profiles")
        .join("scan.default-release");
    let cache_entries = local
        .join("Mozilla")
        .join("Firefox")
        .join("Profiles")
        .join("scan.default-release")
        .join("cache2")
        .join("entries");
    std::fs::create_dir_all(&profile).unwrap();
    std::fs::create_dir_all(&cache_entries).unwrap();
    std::fs::write(profile.join("places.sqlite"), b"firefox-history-control").unwrap();
    std::fs::write(profile.join("favicons.sqlite"), b"firefox-favicons-control").unwrap();
    std::fs::write(profile.join("cookies.sqlite"), b"firefox-cookies-control").unwrap();
    std::fs::write(profile.join("logins.json"), b"firefox-logins-control").unwrap();
    std::fs::write(cache_entries.join("cache-entry"), b"firefox-cache-control").unwrap();
    (profile, cache_entries)
}

#[test]
fn history_scan_previews_current_opera_layout_without_touching_fixture() {
    let temp = tempfile::tempdir().unwrap();
    let local = temp.path().join("local-app-data");
    let roaming = temp.path().join("roaming-app-data");
    std::fs::create_dir_all(&local).unwrap();
    std::fs::create_dir_all(&roaming).unwrap();
    let (profile, cache) = write_current_opera_fixture(&local, &roaming);
    let (firefox_profile, firefox_cache_entries) = write_firefox_fixture(&local, &roaming);
    let firefox_wal_profile = roaming
        .join("Mozilla")
        .join("Firefox")
        .join("Profiles")
        .join("wal-scan.default");
    std::fs::create_dir_all(&firefox_wal_profile).unwrap();
    std::fs::write(
        firefox_wal_profile.join("places.sqlite"),
        b"firefox-wal-main",
    )
    .unwrap();
    std::fs::write(
        firefox_wal_profile.join("places.sqlite-wal"),
        b"uncheckpointed-wal",
    )
    .unwrap();
    let history = profile.join("History");
    let history_before = std::fs::read(&history).unwrap();
    let cache_before = std::fs::read(cache.join("Cache_Data").join("data")).unwrap();
    let firefox_cache_before = std::fs::read(firefox_cache_entries.join("cache-entry")).unwrap();

    let output = Command::new(env!("CARGO_BIN_EXE_wcleaner-cli"))
        .args(["browser", "history-scan"])
        .env("LOCALAPPDATA", &local)
        .env("APPDATA", &roaming)
        .output()
        .unwrap();
    assert!(
        output.status.success(),
        "stdout: {}\nstderr: {}",
        String::from_utf8_lossy(&output.stdout),
        String::from_utf8_lossy(&output.stderr)
    );
    let entries: Vec<serde_json::Value> =
        serde_json::from_slice(&output.stdout).unwrap_or_else(|error| {
            panic!(
                "scan output was not JSON: {error}; stdout: {}",
                String::from_utf8_lossy(&output.stdout)
            )
        });
    let history_entry = entries
        .iter()
        .find(|entry| {
            entry["browser"].as_str() == Some("Opera")
                && entry["profile_id"].as_str() == Some("opera-stable")
                && entry["category"].as_str() == Some("history")
        })
        .unwrap_or_else(|| panic!("missing Opera history scan entry: {entries:?}"));
    let expected_history_path = history.display().to_string();
    assert_eq!(
        history_entry["path"].as_str(),
        Some(expected_history_path.as_str())
    );
    assert_eq!(history_entry["read_only"].as_bool(), Some(true));
    assert_eq!(history_entry["content_enumerated"].as_bool(), Some(true));
    assert_eq!(history_entry["approved_target_count"].as_u64(), Some(1));
    assert!(history_entry["logical_bytes"].as_u64().unwrap() >= history_before.len() as u64);
    assert!(
        history_entry["approval_fingerprint"]
            .as_str()
            .unwrap()
            .len()
            >= 32
    );
    assert!(history_entry.get("browser_running").is_some());
    assert!(history_entry.get("running_process_ids").is_some());
    assert!(history_entry.get("delete_blocked_when_running").is_some());

    let cache_entry = entries
        .iter()
        .find(|entry| {
            entry["browser"].as_str() == Some("Opera")
                && entry["profile_id"].as_str() == Some("opera-stable")
                && entry["category"].as_str() == Some("cache")
        })
        .unwrap_or_else(|| panic!("missing Opera cache scan entry: {entries:?}"));
    let expected_cache_path = cache.display().to_string();
    assert_eq!(
        cache_entry["path"].as_str(),
        Some(expected_cache_path.as_str())
    );
    assert_eq!(cache_entry["approved_target_count"].as_u64(), Some(2));
    assert_ne!(
        history_entry["approval_fingerprint"].as_str(),
        cache_entry["approval_fingerprint"].as_str()
    );

    let cookies_entry = entries
        .iter()
        .find(|entry| {
            entry["browser"].as_str() == Some("Opera")
                && entry["profile_id"].as_str() == Some("opera-stable")
                && entry["category"].as_str() == Some("cookies")
        })
        .unwrap_or_else(|| panic!("missing Opera cookies scan entry: {entries:?}"));
    let expected_cookies_path = profile
        .join("Network")
        .join("Cookies")
        .display()
        .to_string();
    assert_eq!(
        cookies_entry["path"].as_str(),
        Some(expected_cookies_path.as_str())
    );

    let firefox_history_entry = entries
        .iter()
        .find(|entry| {
            entry["browser"].as_str() == Some("Firefox")
                && entry["profile_id"].as_str() == Some("scan.default-release")
                && entry["category"].as_str() == Some("history")
        })
        .unwrap_or_else(|| panic!("missing Firefox history scan entry: {entries:?}"));
    assert_eq!(
        firefox_history_entry["approved_target_count"].as_u64(),
        Some(2)
    );
    let expected_firefox_history_bytes =
        b"firefox-history-control".len() as u64 + b"firefox-favicons-control".len() as u64;
    assert!(
        firefox_history_entry["logical_bytes"].as_u64().unwrap() >= expected_firefox_history_bytes,
        "Firefox history entry did not measure the favicon companion: {firefox_history_entry}"
    );

    let firefox_wal_entry = entries
        .iter()
        .find(|entry| {
            entry["browser"].as_str() == Some("Firefox")
                && entry["profile_id"].as_str() == Some("wal-scan.default")
                && entry["category"].as_str() == Some("history")
        })
        .unwrap_or_else(|| panic!("missing Firefox WAL scan entry: {entries:?}"));
    assert_eq!(firefox_wal_entry["unsupported"].as_bool(), Some(true));
    assert!(
        firefox_wal_entry["issues"]
            .as_array()
            .is_some_and(|issues| issues.iter().any(|issue| {
                issue
                    .as_str()
                    .unwrap_or_default()
                    .contains("uncheckpointed or ambiguous WAL sidecar")
            })),
        "WAL scan entry: {firefox_wal_entry}"
    );

    let firefox_cache_entry = entries
        .iter()
        .find(|entry| {
            entry["browser"].as_str() == Some("Firefox")
                && entry["profile_id"].as_str() == Some("scan.default-release")
                && entry["category"].as_str() == Some("cache")
        })
        .unwrap_or_else(|| panic!("missing Firefox cache scan entry: {entries:?}"));
    let expected_firefox_cache_path = firefox_cache_entries
        .parent()
        .unwrap()
        .display()
        .to_string();
    assert_eq!(
        firefox_cache_entry["path"].as_str(),
        Some(expected_firefox_cache_path.as_str())
    );
    assert_eq!(
        firefox_cache_entry["approved_target_count"].as_u64(),
        Some(1)
    );

    assert_eq!(std::fs::read(&history).unwrap(), history_before);
    assert_eq!(
        std::fs::read(cache.join("Cache_Data").join("data")).unwrap(),
        cache_before
    );
    assert_eq!(
        std::fs::read(profile.join("Bookmarks")).unwrap(),
        b"bookmarks-control"
    );
    assert_eq!(
        std::fs::read(profile.join("Login Data")).unwrap(),
        b"login-control"
    );
    assert_eq!(
        std::fs::read(profile.join("Network").join("Cookies")).unwrap(),
        b"cookies-control"
    );
    assert_eq!(
        std::fs::read(firefox_cache_entries.join("cache-entry")).unwrap(),
        firefox_cache_before
    );
    assert_eq!(
        std::fs::read(firefox_profile.join("places.sqlite")).unwrap(),
        b"firefox-history-control"
    );
    assert_eq!(
        std::fs::read(firefox_profile.join("favicons.sqlite")).unwrap(),
        b"firefox-favicons-control"
    );
    assert_eq!(
        std::fs::read(firefox_profile.join("cookies.sqlite")).unwrap(),
        b"firefox-cookies-control"
    );
    assert_eq!(
        std::fs::read(firefox_profile.join("logins.json")).unwrap(),
        b"firefox-logins-control"
    );
}
