#![cfg(windows)]

use std::process::Command;
use std::sync::atomic::{AtomicUsize, Ordering};

static NEXT_FIXTURE: AtomicUsize = AtomicUsize::new(0);

struct RegistryFixture {
    root: String,
}

impl RegistryFixture {
    fn new(test_name: &str) -> Self {
        let sequence = NEXT_FIXTURE.fetch_add(1, Ordering::Relaxed);
        let nanos = std::time::SystemTime::now()
            .duration_since(std::time::UNIX_EPOCH)
            .unwrap()
            .as_nanos();
        let root = format!(
            r"HKCU\Software\WCleaner\Fixtures\wc50-{test_name}-{}-{sequence}-{nanos}",
            std::process::id()
        );
        Self { root }
    }

    fn user_key(&self, suffix: &str) -> String {
        format!(r"{}\HKCU\{suffix}", self.root)
    }

    fn machine_key(&self, suffix: &str) -> String {
        format!(r"{}\HKLM\{suffix}", self.root)
    }
}

impl Drop for RegistryFixture {
    fn drop(&mut self) {
        let _ =
            wcleaner_windows::delete_registry_key(&wcleaner_core::RegistryView::X64, &self.root);
    }
}

fn fixture_hkcu_relative(key_path: &str) -> String {
    let normalized = key_path.replace('/', "\\");
    if !normalized
        .get(..5)
        .is_some_and(|prefix| prefix.eq_ignore_ascii_case("hkcu\\"))
    {
        panic!("fixture registry keys must stay under HKCU");
    }
    normalized[5..].to_string()
}

fn create_fixture_hkcu_key(key_path: &str) {
    let relative = fixture_hkcu_relative(key_path);
    let mut current = String::new();
    for component in relative.split('\\') {
        if !current.is_empty() {
            current.push('\\');
        }
        current.push_str(component);
        let mut options = windows_registry::CURRENT_USER.options();
        options.read().write().create().wow64_64();
        options
            .open(&current)
            .unwrap_or_else(|error| panic!("failed to create fixture key {current}: {error}"));
    }
}

fn registry_string_bytes(value: &str) -> Vec<u8> {
    value
        .encode_utf16()
        .chain(std::iter::once(0))
        .flat_map(|unit| unit.to_le_bytes())
        .collect()
}

fn write_fixture_string(key_path: &str, value_name: &str, data: &str) {
    create_fixture_hkcu_key(key_path);
    let relative = fixture_hkcu_relative(key_path);
    let mut options = windows_registry::CURRENT_USER.options();
    options.read().write().wow64_64();
    let key = options
        .open(&relative)
        .unwrap_or_else(|error| panic!("failed to open fixture key {key_path}: {error}"));
    key.set_bytes(
        value_name,
        windows_registry::Type::String,
        &registry_string_bytes(data),
    )
    .unwrap_or_else(|error| {
        panic!("failed to write fixture value {key_path}::{value_name}: {error}")
    });
}

fn registry_value_exists(key_path: &str, value_name: &str) -> bool {
    wcleaner_windows::registry_value_exists(&wcleaner_core::RegistryView::X64, key_path, value_name)
        .unwrap()
}

fn cli_output(args: &[&str], envs: &[(&str, &std::path::Path)]) -> std::process::Output {
    let mut command = Command::new(env!("CARGO_BIN_EXE_wcleaner-cli"));
    command.args(args);
    for (name, value) in envs {
        command.env(name, value);
    }
    command.output().unwrap()
}

fn cli_json(args: &[&str], envs: &[(&str, &std::path::Path)]) -> serde_json::Value {
    let output = cli_output(args, envs);
    assert!(
        output.status.success(),
        "CLI failed: status={:?}\nstdout={}\nstderr={}",
        output.status,
        String::from_utf8_lossy(&output.stdout),
        String::from_utf8_lossy(&output.stderr)
    );
    serde_json::from_slice(&output.stdout).unwrap()
}

fn cli_error(args: &[&str], envs: &[(&str, &std::path::Path)]) -> (i32, serde_json::Value) {
    let output = cli_output(args, envs);
    assert!(
        !output.status.success(),
        "CLI unexpectedly succeeded: stdout={}",
        String::from_utf8_lossy(&output.stdout)
    );
    (
        output.status.code().unwrap_or(-1),
        serde_json::from_slice(&output.stderr).unwrap(),
    )
}

fn string_array(value: &serde_json::Value, key: &str) -> Vec<String> {
    value
        .get(key)
        .and_then(serde_json::Value::as_array)
        .unwrap_or_else(|| panic!("missing array field {key}: {value}"))
        .iter()
        .filter_map(|entry| entry.as_str().map(str::to_string))
        .collect()
}

#[test]
fn windows_recent_scan_is_user_scoped_and_excludes_shell_or_document_data() {
    let temp = tempfile::tempdir().unwrap();
    let fixture = RegistryFixture::new("recent-scan");
    let user_a = temp.path().join("user-a");
    let user_b = temp.path().join("user-b");
    let appdata_a = user_a.join("AppData").join("Roaming");
    let appdata_b = user_b.join("AppData").join("Roaming");
    let local_appdata_a = user_a.join("AppData").join("Local");
    let temp_a = user_a.join("AppData").join("Local").join("Temp");
    let recent_a = appdata_a.join(r"Microsoft\Windows\Recent");
    let recent_b = appdata_b.join(r"Microsoft\Windows\Recent");
    std::fs::create_dir_all(&recent_a).unwrap();
    std::fs::create_dir_all(&recent_b).unwrap();
    std::fs::create_dir_all(&temp_a).unwrap();
    std::fs::write(recent_a.join("alpha.lnk"), "synthetic-a").unwrap();
    std::fs::write(recent_a.join("beta.lnk"), "synthetic-b").unwrap();
    std::fs::write(recent_a.join("desktop.ini"), "shell metadata").unwrap();
    std::fs::write(recent_a.join("report.docx"), "must not be cleaned").unwrap();
    std::fs::write(recent_b.join("gamma.lnk"), "sibling-user").unwrap();
    let original_document = temp.path().join("original-report.docx");
    std::fs::write(
        &original_document,
        "original document outside the history store",
    )
    .unwrap();

    let root = fixture.root.clone();
    let scan = cli_json(
        &[
            "windows-history",
            "scan",
            "--category",
            "recent-files",
            "--registry-fixture-root",
            &root,
        ],
        &[
            ("APPDATA", appdata_a.as_path()),
            ("LOCALAPPDATA", local_appdata_a.as_path()),
            ("TEMP", temp_a.as_path()),
            ("TMP", temp_a.as_path()),
        ],
    );
    let entry = scan
        .as_array()
        .and_then(|entries| entries.first())
        .expect("one recent-files scan entry");
    assert_eq!(
        entry.get("category").and_then(|v| v.as_str()),
        Some("recent-files")
    );
    assert_eq!(
        entry
            .get("automatic_candidate_count")
            .and_then(|v| v.as_u64()),
        Some(2)
    );
    assert_eq!(
        entry.get("excluded_target_count").and_then(|v| v.as_u64()),
        Some(2)
    );
    let identities = string_array(entry, "target_identity_preview");
    assert!(
        identities
            .iter()
            .any(|identity| identity.ends_with("alpha.lnk")),
        "{identities:?}"
    );
    assert!(
        identities
            .iter()
            .any(|identity| identity.ends_with("beta.lnk")),
        "{identities:?}"
    );
    assert!(
        !identities
            .iter()
            .any(|identity| identity.contains("gamma.lnk")),
        "{identities:?}"
    );
    assert!(
        !identities
            .iter()
            .any(|identity| identity.contains("report.docx")),
        "{identities:?}"
    );
    assert!(
        !identities
            .iter()
            .any(|identity| identity.contains("desktop.ini")),
        "{identities:?}"
    );
    assert!(
        entry
            .get("retention_warning")
            .and_then(|v| v.as_str())
            .is_some_and(|warning| warning.contains("original documents")),
        "{entry}"
    );
    assert!(original_document.exists());
    assert!(recent_b.join("gamma.lnk").exists());

    let all_categories = cli_json(
        &["windows-history", "scan", "--registry-fixture-root", &root],
        &[
            ("APPDATA", appdata_a.as_path()),
            ("LOCALAPPDATA", local_appdata_a.as_path()),
            ("TEMP", temp_a.as_path()),
            ("TMP", temp_a.as_path()),
        ],
    );
    let names = all_categories
        .as_array()
        .unwrap()
        .iter()
        .filter_map(|entry| entry.get("category").and_then(|v| v.as_str()))
        .collect::<Vec<_>>();
    for expected in [
        "recent-files",
        "automatic-jump-lists",
        "custom-jump-lists",
        "common-dialog-open-save",
        "common-dialog-last-visited",
        "windows-error-reports",
        "windows-temp-files",
        "crash-dumps",
    ] {
        assert!(names.contains(&expected), "{names:?}");
    }
    assert_eq!(
        names.len(),
        names
            .iter()
            .collect::<std::collections::BTreeSet<_>>()
            .len(),
        "category selectors must be distinct: {names:?}"
    );
}

#[test]
fn windows_common_dialog_scan_selects_registry_histories_and_rejects_stale_approval() {
    let temp = tempfile::tempdir().unwrap();
    let fixture = RegistryFixture::new("dialog-scan");
    let profile = temp.path().join("user-a");
    let appdata = profile.join("AppData").join("Roaming");
    let local_appdata = profile.join("AppData").join("Local");
    let temp_dir = local_appdata.join("Temp");
    std::fs::create_dir_all(&temp_dir).unwrap();
    let comdlg32 = fixture.user_key(r"Software\Microsoft\Windows\CurrentVersion\Explorer\ComDlg32");
    let open_save_root = format!(r"{comdlg32}\OpenSavePidlMRU");
    let open_docx = format!(r"{open_save_root}\docx");
    let open_txt = format!(r"{open_save_root}\txt");
    write_fixture_string(&open_save_root, "MRUListEx", "synthetic-order");
    write_fixture_string(&open_docx, "0", "synthetic-docx-zero");
    write_fixture_string(&open_docx, "1", "synthetic-docx-one");
    write_fixture_string(&open_txt, "0", "synthetic-txt-zero");
    let last_visited = format!(r"{comdlg32}\LastVisitedPidlMRU");
    write_fixture_string(&last_visited, "0", "synthetic-last-zero");
    write_fixture_string(&last_visited, "MRUListEx", "synthetic-last-order");

    let root = fixture.root.clone();
    let scan = cli_json(
        &[
            "windows-history",
            "scan",
            "--category",
            "common-dialog-open-save",
            "--registry-fixture-root",
            &root,
        ],
        &[
            ("APPDATA", appdata.as_path()),
            ("LOCALAPPDATA", local_appdata.as_path()),
            ("TEMP", temp_dir.as_path()),
        ],
    );
    let entry = scan.as_array().unwrap().first().unwrap();
    assert_eq!(
        entry
            .get("automatic_candidate_count")
            .and_then(|v| v.as_u64()),
        Some(4),
        "{entry}"
    );
    assert_eq!(
        entry.get("enumeration_complete").and_then(|v| v.as_bool()),
        Some(true)
    );
    let identities = string_array(entry, "target_identity_preview");
    let selected = identities
        .iter()
        .find(|identity| identity.contains(r"opensavepidlmru\docx::0"))
        .unwrap_or_else(|| panic!("missing exact dialog target identity: {identities:?}"))
        .clone();

    let selective = cli_json(
        &[
            "windows-history",
            "scan",
            "--category",
            "common-dialog-open-save",
            "--cleanup-target",
            &selected,
            "--registry-fixture-root",
            &root,
        ],
        &[
            ("APPDATA", appdata.as_path()),
            ("LOCALAPPDATA", local_appdata.as_path()),
            ("TEMP", temp_dir.as_path()),
        ],
    );
    let selective_entry = selective.as_array().unwrap().first().unwrap();
    assert_eq!(
        selective_entry
            .get("approved_target_count")
            .and_then(|v| v.as_u64()),
        Some(1)
    );
    assert_eq!(
        selective_entry
            .get("automatic_candidate_count")
            .and_then(|v| v.as_u64()),
        Some(4)
    );

    let last_scan = cli_json(
        &[
            "windows-history",
            "scan",
            "--category",
            "common-dialog-last-visited",
            "--registry-fixture-root",
            &root,
        ],
        &[
            ("APPDATA", appdata.as_path()),
            ("LOCALAPPDATA", local_appdata.as_path()),
            ("TEMP", temp_dir.as_path()),
        ],
    );
    let last_entry = last_scan.as_array().unwrap().first().unwrap();
    assert_eq!(
        last_entry
            .get("automatic_candidate_count")
            .and_then(|v| v.as_u64()),
        Some(2),
        "{last_entry}"
    );
    assert_ne!(
        entry.get("approval_fingerprint").and_then(|v| v.as_str()),
        last_entry
            .get("approval_fingerprint")
            .and_then(|v| v.as_str()),
        "distinct dialog categories must not share one target-set fingerprint"
    );

    let database = temp.path().join("history.db");
    let database_text = database.to_string_lossy().to_string();
    let (code, error) = cli_error(
        &[
            "windows-history",
            "clean",
            "--category",
            "common-dialog-open-save",
            "--database",
            &database_text,
            "--approve",
            "--approval-fingerprint",
            "definitely-not-the-reviewed-fingerprint",
            "--registry-fixture-root",
            &root,
        ],
        &[
            ("APPDATA", appdata.as_path()),
            ("LOCALAPPDATA", local_appdata.as_path()),
            ("TEMP", temp_dir.as_path()),
        ],
    );
    assert_eq!(code, 3, "{error}");
    assert!(registry_value_exists(&open_docx, "0"));
    assert!(registry_value_exists(&open_txt, "0"));
    assert!(registry_value_exists(&last_visited, "0"));
}

#[test]
fn office_scan_inventories_versions_accounts_and_preserves_non_history_values() {
    let temp = tempfile::tempdir().unwrap();
    let fixture = RegistryFixture::new("office-scan");
    let profile = temp.path().join("user-a");
    let appdata = profile.join("AppData").join("Roaming");
    let office_recent = appdata.join(r"Microsoft\Office\Recent");
    std::fs::create_dir_all(&office_recent).unwrap();
    std::fs::write(office_recent.join("document.lnk"), "synthetic").unwrap();
    std::fs::write(office_recent.join("desktop.ini"), "shell metadata").unwrap();
    std::fs::write(office_recent.join("keep.docx"), "protected document").unwrap();

    let office_base = fixture.user_key(r"Software\Microsoft\Office");
    let word16 = format!(r"{office_base}\16.0\Word\File MRU");
    write_fixture_string(&word16, "Item 1", "synthetic-word-one");
    write_fixture_string(&word16, "Item 2", "synthetic-word-two");
    write_fixture_string(&word16, "Max Display", "50");
    let word16_account = format!(r"{office_base}\16.0\Word\User MRU\LiveId_synthetic\File MRU");
    write_fixture_string(&word16_account, "Item 1", "synthetic-account-one");
    write_fixture_string(&word16_account, "Max Display", "50");
    let excel16_account = format!(r"{office_base}\16.0\Excel\UserMRU\ADAL_synthetic\File MRU");
    write_fixture_string(&excel16_account, "Item 1", "synthetic-excel-account");
    let excel15 = format!(r"{office_base}\15.0\Excel\File MRU");
    write_fixture_string(&excel15, "Item 1", "synthetic-parallel-version");
    let outlook16 = format!(r"{office_base}\16.0\Outlook\File MRU");
    write_fixture_string(&outlook16, "Item 1", "synthetic-outlook-not-in-scope");
    let word11 = format!(r"{office_base}\11.0\Word\File MRU");
    write_fixture_string(&word11, "Item 1", "synthetic-legacy-not-in-scope");

    let machine_office = fixture.machine_key(r"Software\Microsoft\Office");
    for (version, application) in [
        ("16.0", "Word"),
        ("16.0", "Excel"),
        ("16.0", "Outlook"),
        ("15.0", "Excel"),
    ] {
        write_fixture_string(
            &format!(r"{machine_office}\{version}\{application}\InstallRoot"),
            "Path",
            r"C:\Program Files\Microsoft Office\fixture",
        );
    }
    write_fixture_string(
        &format!(r"{machine_office}\ClickToRun\Inventory\Office\16.0"),
        "OfficePackageVersion",
        "16.0.synthetic",
    );
    write_fixture_string(
        &format!(r"{machine_office}\ClickToRun\Inventory\Office\16.0"),
        "OfficeProductReleaseIds",
        "O365ProPlusRetail",
    );

    let root = fixture.root.clone();
    let scan = cli_json(
        &["office-history", "scan", "--registry-fixture-root", &root],
        &[("APPDATA", appdata.as_path())],
    );
    assert_eq!(
        scan.get("office_detected").and_then(|v| v.as_bool()),
        Some(true),
        "{scan}"
    );
    assert_eq!(
        scan.get("office_detection_status").and_then(|v| v.as_str()),
        Some("detected")
    );
    assert_eq!(
        scan.get("file_mru_automatic_candidate_count")
            .and_then(|v| v.as_u64()),
        Some(5),
        "{scan}"
    );
    let identities = string_array(&scan, "file_mru_target_identity_preview");
    assert!(
        identities
            .iter()
            .any(|identity| identity.contains("liveid_synthetic")),
        "{identities:?}"
    );
    assert!(
        identities
            .iter()
            .any(|identity| identity.contains("adal_synthetic")),
        "{identities:?}"
    );
    assert!(
        !identities
            .iter()
            .any(|identity| identity.contains("max display")),
        "{identities:?}"
    );
    assert!(
        !identities
            .iter()
            .any(|identity| identity.contains("outlook")),
        "{identities:?}"
    );
    assert!(
        !identities
            .iter()
            .any(|identity| identity.contains(r"\11.0\")),
        "{identities:?}"
    );

    let installations = scan
        .get("office_installations")
        .and_then(serde_json::Value::as_array)
        .unwrap();
    assert!(
        installations.iter().any(|entry| {
            entry.get("office_version").and_then(|v| v.as_str()) == Some("16.0")
                && entry
                    .get("install_root_applications")
                    .and_then(serde_json::Value::as_array)
                    .is_some_and(|applications| {
                        applications
                            .iter()
                            .any(|application| application.as_str() == Some("Word"))
                            && applications
                                .iter()
                                .any(|application| application.as_str() == Some("Outlook"))
                    })
                && entry
                    .get("click_to_run_product_release_ids")
                    .and_then(serde_json::Value::as_array)
                    .is_some_and(|ids| {
                        ids.iter()
                            .any(|id| id.as_str() == Some("O365ProPlusRetail"))
                    })
        }),
        "16.0 install and Click-to-Run evidence missing: {installations:?}"
    );
    assert!(
        installations.iter().any(|entry| {
            entry.get("office_version").and_then(|v| v.as_str()) == Some("15.0")
                && entry
                    .get("install_root_applications")
                    .and_then(serde_json::Value::as_array)
                    .is_some_and(|applications| {
                        applications
                            .iter()
                            .any(|application| application.as_str() == Some("Excel"))
                    })
        }),
        "parallel 15.0 install evidence missing: {installations:?}"
    );

    let selected_identity = identities
        .iter()
        .find(|identity| identity.contains("liveid_synthetic"))
        .unwrap_or_else(|| panic!("missing account-scoped Office target: {identities:?}"))
        .clone();
    let selective = cli_json(
        &[
            "office-history",
            "scan",
            "--category",
            "file-mru",
            "--cleanup-target",
            &selected_identity,
            "--registry-fixture-root",
            &root,
        ],
        &[("APPDATA", appdata.as_path())],
    );
    assert_eq!(
        selective
            .get("file_mru_target_count")
            .and_then(|v| v.as_u64()),
        Some(1),
        "{selective}"
    );
    assert_eq!(
        selective
            .get("file_mru_automatic_candidate_count")
            .and_then(|v| v.as_u64()),
        Some(5),
        "{selective}"
    );
    assert_ne!(
        selective
            .get("file_mru_approval_fingerprint")
            .and_then(|v| v.as_str()),
        scan.get("file_mru_approval_fingerprint")
            .and_then(|v| v.as_str()),
        "selective and full Office target-set fingerprints must differ"
    );

    let registry_keys = scan
        .get("registry_mru_keys")
        .and_then(serde_json::Value::as_array)
        .unwrap();
    assert!(
        registry_keys.iter().any(|key| {
            key.get("account_identity").and_then(|v| v.as_str()) == Some("LiveId_synthetic")
                && key.get("history_value_count").and_then(|v| v.as_u64()) == Some(1)
                && key.get("non_history_value_count").and_then(|v| v.as_u64()) == Some(1)
        }),
        "{registry_keys:?}"
    );
    assert!(
        registry_keys.iter().any(|key| {
            key.get("application").and_then(|v| v.as_str()) == Some("Outlook")
                && key.get("supported_application").and_then(|v| v.as_bool()) == Some(false)
        }),
        "{registry_keys:?}"
    );
    assert!(
        registry_keys.iter().any(|key| {
            key.get("office_version").and_then(|v| v.as_str()) == Some("11.0")
                && key.get("supported_version").and_then(|v| v.as_bool()) == Some(false)
        }),
        "{registry_keys:?}"
    );

    let file_categories = scan
        .get("file_categories")
        .and_then(serde_json::Value::as_array)
        .unwrap();
    let recent = file_categories
        .iter()
        .find(|entry| entry.get("category").and_then(|v| v.as_str()) == Some("office-recent"))
        .unwrap();
    assert_eq!(
        recent
            .get("automatic_candidate_count")
            .and_then(|v| v.as_u64()),
        Some(1)
    );
    assert_eq!(
        recent.get("excluded_target_count").and_then(|v| v.as_u64()),
        Some(2)
    );

    let versions = scan
        .get("supported_office_versions")
        .and_then(serde_json::Value::as_array)
        .unwrap();
    for version in ["12.0", "14.0", "15.0", "16.0"] {
        assert!(
            versions.iter().any(|entry| {
                entry.get("office_version").and_then(|v| v.as_str()) == Some(version)
                    && entry
                        .get("file_mru_layout_supported")
                        .and_then(|v| v.as_bool())
                        == Some(true)
            }),
            "{versions:?}"
        );
    }
    assert!(versions.iter().any(|entry| {
        entry.get("office_version").and_then(|v| v.as_str()) == Some("11.0")
            && entry
                .get("file_mru_layout_supported")
                .and_then(|v| v.as_bool())
                == Some(false)
    }));
    let applications = scan
        .get("supported_office_applications")
        .and_then(serde_json::Value::as_array)
        .unwrap()
        .iter()
        .filter_map(|entry| entry.as_str())
        .collect::<Vec<_>>();
    assert_eq!(applications, ["Word", "Excel", "PowerPoint", "Access"]);

    let database = temp.path().join("history.db");
    let database_text = database.to_string_lossy().to_string();
    let (code, error) = cli_error(
        &[
            "office-history",
            "clean",
            "--category",
            "file-mru",
            "--database",
            &database_text,
            "--approve",
            "--approval-fingerprint",
            "definitely-not-the-reviewed-fingerprint",
            "--registry-fixture-root",
            &root,
        ],
        &[("APPDATA", appdata.as_path())],
    );
    assert_eq!(code, 3, "{error}");
    assert!(registry_value_exists(&word16, "Item 1"));
    assert!(registry_value_exists(&word16, "Max Display"));
    assert!(registry_value_exists(&word16_account, "Item 1"));
    assert!(registry_value_exists(&outlook16, "Item 1"));
    assert!(office_recent.join("document.lnk").exists());
    assert!(office_recent.join("keep.docx").exists());
}

#[test]
fn office_scan_handles_missing_office_as_explicit_noop() {
    let temp = tempfile::tempdir().unwrap();
    let fixture = RegistryFixture::new("office-missing");
    let profile = temp.path().join("user-a");
    let appdata = profile.join("AppData").join("Roaming");
    std::fs::create_dir_all(&appdata).unwrap();
    let root = fixture.root.clone();
    let scan = cli_json(
        &["office-history", "scan", "--registry-fixture-root", &root],
        &[("APPDATA", appdata.as_path())],
    );
    assert_eq!(
        scan.get("office_detected").and_then(|v| v.as_bool()),
        Some(false),
        "{scan}"
    );
    assert_eq!(
        scan.get("office_detection_status").and_then(|v| v.as_str()),
        Some("not_detected")
    );
    assert_eq!(
        scan.get("file_mru_automatic_candidate_count")
            .and_then(|v| v.as_u64()),
        Some(0)
    );
    assert_eq!(
        scan.get("file_mru_target_count").and_then(|v| v.as_u64()),
        Some(0)
    );
    let file_categories = scan
        .get("file_categories")
        .and_then(serde_json::Value::as_array)
        .unwrap();
    let recent = file_categories
        .iter()
        .find(|entry| entry.get("category").and_then(|v| v.as_str()) == Some("office-recent"))
        .unwrap();
    assert_eq!(recent.get("present").and_then(|v| v.as_bool()), Some(false));

    let fingerprint = scan
        .get("file_mru_approval_fingerprint")
        .and_then(|v| v.as_str())
        .expect("missing-Office scan must emit the empty-set fingerprint")
        .to_string();
    let database = temp.path().join("missing-office-history.db");
    let database_text = database.to_string_lossy().to_string();
    let clean = cli_json(
        &[
            "office-history",
            "clean",
            "--category",
            "file-mru",
            "--database",
            &database_text,
            "--approve",
            "--approval-fingerprint",
            &fingerprint,
            "--registry-fixture-root",
            &root,
        ],
        &[("APPDATA", appdata.as_path())],
    );
    assert_eq!(
        clean.get("status").and_then(|v| v.as_str()),
        Some("already_clear"),
        "{clean}"
    );
    assert_eq!(
        clean.get("office_detected").and_then(|v| v.as_bool()),
        Some(false),
        "{clean}"
    );
}

#[test]
fn registry_fixture_root_rejects_real_registry_namespaces() {
    let temp = tempfile::tempdir().unwrap();
    let profile = temp.path().join("user-a");
    let appdata = profile.join("AppData").join("Roaming");
    std::fs::create_dir_all(&appdata).unwrap();
    let (code, error) = cli_error(
        &[
            "office-history",
            "scan",
            "--registry-fixture-root",
            r"HKCU\Software\Microsoft",
        ],
        &[("APPDATA", appdata.as_path())],
    );
    assert_eq!(code, 4, "{error}");
    assert!(
        error
            .get("error")
            .and_then(|error| error.get("class"))
            .and_then(|v| v.as_str())
            == Some("target_invalid"),
        "{error}"
    );
}
