#![cfg(windows)]

use serde_json::json;
use std::path::{Path, PathBuf};
use std::process::Command;
use wcleaner_core::RegistryView;
use wcleaner_windows::{
    DesktopInstallDiscoveryFixture, DesktopInstallSourceRecord, MsiEnumerationIssue,
    MsiEnumerationUserScope, MsiInstallContext,
};

const MACHINE_PRODUCT: &str = "{11111111-1111-4111-8111-111111111111}";
const USER_PRODUCT: &str = "{22222222-2222-4222-8222-222222222222}";
const USER_A_SID: &str = "S-1-5-21-1000000001-1000000002-1000000003-1001";
const USER_B_SID: &str = "S-1-5-21-1000000001-1000000002-1000000003-1002";
const UNINSTALL_ROOT: &str = r"Software\Microsoft\Windows\CurrentVersion\Uninstall";

struct FixtureSetup {
    document: DesktopInstallDiscoveryFixture,
    machine_name: String,
    machine_key: String,
    machine_location: String,
    machine_size_bytes: u64,
    user_name: String,
    user_a_location: String,
    user_b_location: String,
    architecture_name: String,
    versioned_name: String,
    hidden_name: String,
    maintenance_marker: PathBuf,
}

fn uninstall_key(root: &str, child: &str) -> String {
    format!(r"{root}\{UNINSTALL_ROOT}\{child}")
}

fn lab_path(root: &Path, relative: &Path) -> String {
    root.join(relative).display().to_string()
}

fn package<'a>(
    lab: &'a wcleaner_fixtures::FixtureLabManifest,
    package_id: &str,
) -> &'a wcleaner_fixtures::FixturePackage {
    lab.packages
        .iter()
        .find(|package| package.package_id == package_id)
        .unwrap_or_else(|| panic!("fixture package missing: {package_id}"))
}

fn fixture_setup(temp: &tempfile::TempDir) -> FixtureSetup {
    let lab_root = temp.path().join("lab");
    let lab = wcleaner_fixtures::create_fixture_lab(&lab_root).unwrap();
    let machine_package = package(&lab, "fixture-msi-machine");
    let user_package = package(&lab, "fixture-exe-user");
    let side_one = package(&lab, "fixture-side-by-side-1");
    let side_two = package(&lab, "fixture-side-by-side-2");

    let machine_name = machine_package.display_name.clone();
    let machine_location = lab_path(&lab_root, &machine_package.install_root);
    let machine_key = uninstall_key("HKLM", MACHINE_PRODUCT);
    let machine_size_bytes = 8 * 1024 * 1024;
    let user_name = user_package.display_name.clone();
    let user_a_location = lab_path(&lab_root, &user_package.install_root);
    let user_b_location = lab_path(
        &lab_root,
        Path::new(r"Users\FixtureUserB\AppData\Local\Programs\WCleanerFixtureExe"),
    );
    let architecture_name = "WCleaner Architecture Fixture".to_string();
    let versioned_name = "WCleaner Side-by-Side Fixture".to_string();
    let hidden_name = "WCleaner Hidden System Fixture".to_string();
    let maintenance_marker = lab_root.join("maintenance-executed.txt");
    let maintenance_command = format!(
        "cmd.exe /c echo executed>\"{}\"",
        maintenance_marker.display()
    );
    let msi_cache = lab_root.join("msi-cache");
    std::fs::create_dir_all(&msi_cache).unwrap();
    let machine_cached_package = msi_cache.join("machine-fixture.msi");
    let user_a_cached_package = msi_cache.join("user-a-fixture.msi");
    let user_b_cached_package = msi_cache.join("user-b-fixture.msi");
    for cached_package in [
        &machine_cached_package,
        &user_a_cached_package,
        &user_b_cached_package,
    ] {
        std::fs::write(cached_package, "synthetic cached installer evidence").unwrap();
    }
    let user_key = uninstall_key("HKCU", USER_PRODUCT);
    let architecture_key = uninstall_key("HKLM", "WCleanerArchitectureFixture");

    let document = DesktopInstallDiscoveryFixture::new(vec![
        DesktopInstallSourceRecord::UninstallRegistry {
            registry_key: machine_key.clone(),
            registry_view: RegistryView::X64,
            display_name: machine_name.clone(),
            version: Some(machine_package.version.clone()),
            publisher: None,
            install_location: None,
            uninstall_command: Some(format!("msiexec.exe /x{MACHINE_PRODUCT}")),
            quiet_uninstall_command: None,
            product_id: Some(MACHINE_PRODUCT.into()),
            owner_sid: None,
            size_bytes: Some(machine_size_bytes),
            system_component: false,
        },
        DesktopInstallSourceRecord::MsiProduct {
            product_id: MACHINE_PRODUCT.into(),
            context: MsiInstallContext::Machine,
            owner_sid: None,
            display_name: machine_name.clone(),
            version: Some(machine_package.version.clone()),
            publisher: Some("WCleaner Fixture Publisher".into()),
            install_location: Some(machine_location.clone()),
            local_package: Some(machine_cached_package.display().to_string()),
        },
        DesktopInstallSourceRecord::UninstallRegistry {
            registry_key: machine_key.clone(),
            registry_view: RegistryView::X86,
            display_name: machine_name.clone(),
            version: Some(machine_package.version.clone()),
            publisher: None,
            install_location: None,
            uninstall_command: Some(format!("msiexec.exe /x{MACHINE_PRODUCT}")),
            quiet_uninstall_command: None,
            product_id: Some(MACHINE_PRODUCT.into()),
            owner_sid: None,
            size_bytes: Some(machine_size_bytes),
            system_component: false,
        },
        DesktopInstallSourceRecord::UninstallRegistry {
            registry_key: architecture_key.clone(),
            registry_view: RegistryView::X86,
            display_name: architecture_name.clone(),
            version: Some("1.0.0".into()),
            publisher: Some("WCleaner Fixture Publisher".into()),
            install_location: Some(lab_path(&lab_root, Path::new(r"ProgramFiles\ArchFixture"))),
            uninstall_command: Some(lab_path(
                &lab_root,
                Path::new(r"ProgramFiles\ArchFixture\uninstall.exe"),
            )),
            quiet_uninstall_command: None,
            product_id: None,
            owner_sid: None,
            size_bytes: Some(1024 * 1024),
            system_component: false,
        },
        DesktopInstallSourceRecord::UninstallRegistry {
            registry_key: architecture_key,
            registry_view: RegistryView::X64,
            display_name: architecture_name.clone(),
            version: Some("1.0.0".into()),
            publisher: Some("WCleaner Fixture Publisher".into()),
            install_location: Some(lab_path(&lab_root, Path::new(r"ProgramFiles\ArchFixture"))),
            uninstall_command: Some(lab_path(
                &lab_root,
                Path::new(r"ProgramFiles\ArchFixture\uninstall.exe"),
            )),
            quiet_uninstall_command: None,
            product_id: None,
            owner_sid: None,
            size_bytes: Some(1024 * 1024),
            system_component: false,
        },
        DesktopInstallSourceRecord::UninstallRegistry {
            registry_key: user_key.clone(),
            registry_view: RegistryView::X64,
            display_name: user_name.clone(),
            version: Some(user_package.version.clone()),
            publisher: None,
            install_location: None,
            uninstall_command: Some(format!(r"{}\uninstall.exe /S", user_a_location)),
            quiet_uninstall_command: None,
            product_id: Some(USER_PRODUCT.into()),
            owner_sid: Some(USER_A_SID.into()),
            size_bytes: Some(2 * 1024 * 1024),
            system_component: false,
        },
        DesktopInstallSourceRecord::MsiProduct {
            product_id: USER_PRODUCT.into(),
            context: MsiInstallContext::UserManaged,
            owner_sid: Some(USER_A_SID.into()),
            display_name: user_name.clone(),
            version: Some(user_package.version.clone()),
            publisher: Some("WCleaner User Publisher".into()),
            install_location: Some(user_a_location.clone()),
            local_package: Some(user_a_cached_package.display().to_string()),
        },
        DesktopInstallSourceRecord::UninstallRegistry {
            registry_key: user_key.clone(),
            registry_view: RegistryView::X86,
            display_name: user_name.clone(),
            version: Some(user_package.version.clone()),
            publisher: None,
            install_location: None,
            uninstall_command: Some(format!(r"{}\uninstall.exe /S", user_a_location)),
            quiet_uninstall_command: None,
            product_id: Some(USER_PRODUCT.into()),
            owner_sid: Some(USER_A_SID.into()),
            size_bytes: Some(2 * 1024 * 1024),
            system_component: false,
        },
        DesktopInstallSourceRecord::MsiProduct {
            product_id: USER_PRODUCT.into(),
            context: MsiInstallContext::UserUnmanaged,
            owner_sid: Some(USER_B_SID.into()),
            display_name: user_name.clone(),
            version: Some(user_package.version.clone()),
            publisher: Some("WCleaner User Publisher".into()),
            install_location: Some(user_b_location.clone()),
            local_package: Some(user_b_cached_package.display().to_string()),
        },
        DesktopInstallSourceRecord::UninstallRegistry {
            registry_key: uninstall_key("HKLM", "WCleanerSideBySide-1.0.0"),
            registry_view: RegistryView::X64,
            display_name: versioned_name.clone(),
            version: Some(side_one.version.clone()),
            publisher: Some("WCleaner Fixture Publisher".into()),
            install_location: Some(lab_path(&lab_root, &side_one.install_root)),
            uninstall_command: Some(
                lab_path(&lab_root, &side_one.install_root) + r"\uninstall.exe",
            ),
            quiet_uninstall_command: None,
            product_id: None,
            owner_sid: None,
            size_bytes: None,
            system_component: false,
        },
        DesktopInstallSourceRecord::UninstallRegistry {
            registry_key: uninstall_key("HKLM", "WCleanerSideBySide-2.0.0"),
            registry_view: RegistryView::X64,
            display_name: versioned_name.clone(),
            version: Some(side_two.version.clone()),
            publisher: Some("WCleaner Fixture Publisher".into()),
            install_location: Some(lab_path(&lab_root, &side_two.install_root)),
            uninstall_command: Some(
                lab_path(&lab_root, &side_two.install_root) + r"\uninstall.exe",
            ),
            quiet_uninstall_command: None,
            product_id: None,
            owner_sid: None,
            size_bytes: None,
            system_component: false,
        },
        DesktopInstallSourceRecord::UninstallRegistry {
            registry_key: uninstall_key("HKLM", "WCleanerHiddenSystemFixture"),
            registry_view: RegistryView::X64,
            display_name: hidden_name.clone(),
            version: Some("3.0.0".into()),
            publisher: Some("WCleaner Fixture Publisher".into()),
            install_location: None,
            uninstall_command: Some(maintenance_command),
            quiet_uninstall_command: None,
            product_id: None,
            owner_sid: None,
            size_bytes: None,
            system_component: true,
        },
    ]);

    FixtureSetup {
        document,
        machine_name,
        machine_key,
        machine_location,
        machine_size_bytes,
        user_name,
        user_a_location,
        user_b_location,
        architecture_name,
        versioned_name,
        hidden_name,
        maintenance_marker,
    }
}

fn write_fixture(temp: &tempfile::TempDir, document: &DesktopInstallDiscoveryFixture) -> PathBuf {
    let path = temp.path().join("desktop-install-discovery.json");
    std::fs::write(&path, serde_json::to_vec_pretty(document).unwrap()).unwrap();
    path
}

fn machine_msi_fixture_records(
    product_id: &str,
    display_name: &str,
    version: &str,
    install_location: &Path,
    local_package: &Path,
) -> Vec<DesktopInstallSourceRecord> {
    vec![
        DesktopInstallSourceRecord::UninstallRegistry {
            registry_key: uninstall_key("HKLM", product_id),
            registry_view: RegistryView::X64,
            display_name: display_name.into(),
            version: Some(version.into()),
            publisher: Some("WCleaner Fixture Publisher".into()),
            install_location: Some(install_location.display().to_string()),
            uninstall_command: Some(format!("msiexec.exe /x{product_id}")),
            quiet_uninstall_command: None,
            product_id: Some(product_id.into()),
            owner_sid: None,
            size_bytes: Some(1024 * 1024),
            system_component: false,
        },
        DesktopInstallSourceRecord::MsiProduct {
            product_id: product_id.into(),
            context: MsiInstallContext::Machine,
            owner_sid: None,
            display_name: display_name.into(),
            version: Some(version.into()),
            publisher: Some("WCleaner Fixture Publisher".into()),
            install_location: Some(install_location.display().to_string()),
            local_package: Some(local_package.display().to_string()),
        },
    ]
}

fn user_msi_fixture_records(
    product_id: &str,
    display_name: &str,
    install_location: &Path,
    local_package: &Path,
    owner_sid: &str,
) -> Vec<DesktopInstallSourceRecord> {
    vec![
        DesktopInstallSourceRecord::UninstallRegistry {
            registry_key: uninstall_key("HKCU", product_id),
            registry_view: RegistryView::X64,
            display_name: display_name.into(),
            version: Some("1.0.0".into()),
            publisher: Some("WCleaner Fixture Publisher".into()),
            install_location: Some(install_location.display().to_string()),
            uninstall_command: Some(format!("msiexec.exe /x{product_id}")),
            quiet_uninstall_command: None,
            product_id: Some(product_id.into()),
            owner_sid: Some(owner_sid.into()),
            size_bytes: Some(1024 * 1024),
            system_component: false,
        },
        DesktopInstallSourceRecord::MsiProduct {
            product_id: product_id.into(),
            context: MsiInstallContext::UserUnmanaged,
            owner_sid: Some(owner_sid.into()),
            display_name: display_name.into(),
            version: Some("1.0.0".into()),
            publisher: Some("WCleaner Fixture Publisher".into()),
            install_location: Some(install_location.display().to_string()),
            local_package: Some(local_package.display().to_string()),
        },
    ]
}

fn cli_test_command() -> Command {
    let mut command = Command::new(env!("CARGO_BIN_EXE_wcleaner-cli"));
    command.env_remove(wcleaner_windows::TEST_DESKTOP_INSTALL_FIXTURE_ENV);
    command
}

fn cli_output(args: &[&str]) -> std::process::Output {
    cli_test_command().args(args).output().unwrap()
}

fn cli_output_with_localappdata(args: &[&str], localappdata: &Path) -> std::process::Output {
    cli_test_command()
        .args(args)
        .env("LOCALAPPDATA", localappdata)
        .output()
        .unwrap()
}

fn cli_output_with_isolated_inventory(
    args: &[&str],
    localappdata: &Path,
    inventory_fixture: &Path,
) -> std::process::Output {
    cli_test_command()
        .args(args)
        .env("LOCALAPPDATA", localappdata)
        .env(
            wcleaner_windows::TEST_DESKTOP_INSTALL_FIXTURE_ENV,
            inventory_fixture,
        )
        .output()
        .unwrap()
}

fn cli_json_with_localappdata(args: &[&str], localappdata: &Path) -> serde_json::Value {
    let output = cli_output_with_localappdata(args, localappdata);
    assert!(
        output.status.success(),
        "CLI failed: status={:?}
stdout={}
stderr={}",
        output.status,
        String::from_utf8_lossy(&output.stdout),
        String::from_utf8_lossy(&output.stderr)
    );
    serde_json::from_slice(&output.stdout).unwrap_or_else(|error| {
        panic!(
            "CLI stdout was not JSON: {error}; stdout={}",
            String::from_utf8_lossy(&output.stdout)
        )
    })
}

fn cli_json(args: &[&str]) -> serde_json::Value {
    let output = cli_output(args);
    assert!(
        output.status.success(),
        "CLI failed: status={:?}\nstdout={}\nstderr={}",
        output.status,
        String::from_utf8_lossy(&output.stdout),
        String::from_utf8_lossy(&output.stderr)
    );
    serde_json::from_slice(&output.stdout).unwrap_or_else(|error| {
        panic!(
            "CLI stdout was not JSON: {error}; stdout={}",
            String::from_utf8_lossy(&output.stdout)
        )
    })
}

struct ForcedScanIsolatedEnv {
    app_data: PathBuf,
    local_app_data: PathBuf,
    program_data: PathBuf,
    program_files: PathBuf,
    program_files_x86: PathBuf,
    public: PathBuf,
    user_profile: PathBuf,
}

impl ForcedScanIsolatedEnv {
    fn new(root: &Path) -> Self {
        let user_profile = root.join("Users").join("FixtureUser");
        let app_data = user_profile.join(r"AppData\Roaming");
        let local_app_data = user_profile.join(r"AppData\Local");
        let program_data = root.join("ProgramData");
        let program_files = root.join("ProgramFiles");
        let program_files_x86 = root.join("ProgramFilesX86");
        let public = root.join("Users").join("Public");
        for path in [
            &app_data,
            &local_app_data,
            &program_data,
            &program_files,
            &program_files_x86,
            &public,
        ] {
            std::fs::create_dir_all(path).unwrap();
        }
        std::fs::create_dir_all(program_data.join(r"Microsoft\Windows\Start Menu\Programs"))
            .unwrap();
        std::fs::create_dir_all(app_data.join(r"Microsoft\Windows\Start Menu\Programs")).unwrap();
        std::fs::create_dir_all(user_profile.join("Desktop")).unwrap();
        std::fs::create_dir_all(public.join("Desktop")).unwrap();
        Self {
            app_data,
            local_app_data,
            program_data,
            program_files,
            program_files_x86,
            public,
            user_profile,
        }
    }

    fn command(&self) -> Command {
        let mut command = cli_test_command();
        command
            .env("APPDATA", &self.app_data)
            .env("LOCALAPPDATA", &self.local_app_data)
            .env("PROGRAMDATA", &self.program_data)
            .env("ProgramFiles", &self.program_files)
            .env("ProgramFiles(x86)", &self.program_files_x86)
            .env("PUBLIC", &self.public)
            .env("USERPROFILE", &self.user_profile);
        command
    }
}

fn cli_output_forced_env(env: &ForcedScanIsolatedEnv, args: &[&str]) -> std::process::Output {
    env.command().args(args).output().unwrap()
}

fn cli_json_forced_env(env: &ForcedScanIsolatedEnv, args: &[&str]) -> serde_json::Value {
    let output = cli_output_forced_env(env, args);
    assert!(
        output.status.success(),
        "CLI failed: status={:?}\nstdout={}\nstderr={}",
        output.status,
        String::from_utf8_lossy(&output.stdout),
        String::from_utf8_lossy(&output.stderr)
    );
    serde_json::from_slice(&output.stdout).unwrap_or_else(|error| {
        panic!(
            "CLI stdout was not JSON: {error}; stdout={}",
            String::from_utf8_lossy(&output.stdout)
        )
    })
}

fn empty_inventory_fixture(temp: &tempfile::TempDir) -> PathBuf {
    write_fixture(temp, &DesktopInstallDiscoveryFixture::new(vec![]))
}

fn forced_report_text(report: &serde_json::Value) -> String {
    report.to_string().to_lowercase()
}

fn entries_named<'a>(
    entries: &'a [serde_json::Value],
    display_name: &str,
) -> Vec<&'a serde_json::Value> {
    entries
        .iter()
        .filter(|entry| entry["display_name"].as_str() == Some(display_name))
        .collect()
}

#[test]
fn cli_fixture_inventory_merges_msi_and_preserves_scope_version_and_architecture() {
    let temp = tempfile::tempdir().unwrap();
    let setup = fixture_setup(&temp);
    let fixture = write_fixture(&temp, &setup.document);

    let inventory = cli_json(&[
        "inventory",
        "list",
        "--include-hidden",
        "--format",
        "json",
        "--inventory-fixture",
        &fixture.display().to_string(),
    ]);
    let entries = inventory.as_array().expect("inventory must be an array");
    assert_eq!(entries.len(), 8, "unexpected merged inventory: {inventory}");
    assert!(
        entries.iter().all(|entry| entry["display_name"]
            .as_str()
            .is_some_and(|name| name.starts_with("WCleaner"))),
        "fixture inventory leaked host entries: {inventory}"
    );

    let machine = entries_named(entries, &setup.machine_name);
    assert_eq!(
        machine.len(),
        1,
        "MSI registry/enumeration records did not merge"
    );
    let machine = machine[0];
    assert_eq!(machine["product_id"].as_str(), Some(MACHINE_PRODUCT));
    assert_eq!(
        machine["registry_key"].as_str(),
        Some(setup.machine_key.as_str())
    );
    assert_eq!(machine["registry_view"].as_str(), Some("X64"));
    assert_eq!(machine["account_scope"].as_str(), Some("Machine"));
    assert_eq!(machine["kind"].as_str(), Some("Msi"));
    assert_eq!(
        machine["publisher"].as_str(),
        Some("WCleaner Fixture Publisher")
    );
    assert_eq!(
        machine["install_location"].as_str(),
        Some(setup.machine_location.as_str())
    );
    assert_eq!(
        machine["size_bytes"].as_u64(),
        Some(setup.machine_size_bytes)
    );
    assert!(
        machine["quiet_uninstall_command"]
            .as_str()
            .is_some_and(|command| command.contains("/qn")),
        "MSI metadata did not contribute the quiet uninstall command: {machine}"
    );

    let architecture = entries_named(entries, &setup.architecture_name);
    assert_eq!(
        architecture.len(),
        2,
        "x86 and x64 HKLM registrations must remain separate"
    );
    let mut views = architecture
        .iter()
        .filter_map(|entry| entry["registry_view"].as_str())
        .collect::<Vec<_>>();
    views.sort_unstable();
    assert_eq!(views, ["X64", "X86"]);
    assert_ne!(
        architecture[0]["stable_id"].as_str(),
        architecture[1]["stable_id"].as_str()
    );

    let users = entries_named(entries, &setup.user_name);
    assert_eq!(users.len(), 2, "per-user MSI installs must remain separate");
    let user_a = users
        .iter()
        .find(|entry| entry["owner_sid"].as_str() == Some(USER_A_SID))
        .expect("missing user A install");
    let user_b = users
        .iter()
        .find(|entry| entry["owner_sid"].as_str() == Some(USER_B_SID))
        .expect("missing user B install");
    assert!(user_a["registry_key"].as_str().is_some());
    assert_eq!(
        user_a["install_location"].as_str(),
        Some(setup.user_a_location.as_str())
    );
    assert!(user_b["registry_key"].is_null());
    assert_eq!(
        user_b["install_location"].as_str(),
        Some(setup.user_b_location.as_str())
    );
    assert_ne!(user_a["stable_id"].as_str(), user_b["stable_id"].as_str());

    let versions = entries_named(entries, &setup.versioned_name);
    assert_eq!(versions.len(), 2, "side-by-side versions were merged");
    let mut version_values = versions
        .iter()
        .filter_map(|entry| entry["version"].as_str())
        .collect::<Vec<_>>();
    version_values.sort_unstable();
    assert_eq!(version_values, ["1.0.0", "2.0.0"]);

    let hidden = entries_named(entries, &setup.hidden_name);
    assert_eq!(hidden.len(), 1);
    assert_eq!(hidden[0]["hidden"].as_bool(), Some(true));
    assert_eq!(hidden[0]["system_component"].as_bool(), Some(true));
    assert!(
        !setup.maintenance_marker.exists(),
        "inventory executed the registered maintenance command"
    );
}

#[test]
fn cli_fixture_export_and_hidden_filter_are_read_only() {
    let temp = tempfile::tempdir().unwrap();
    let setup = fixture_setup(&temp);
    let fixture = write_fixture(&temp, &setup.document);
    let before = std::fs::read(&fixture).unwrap();

    let visible = cli_json(&[
        "inventory",
        "list",
        "--format",
        "json",
        "--inventory-fixture",
        &fixture.display().to_string(),
    ]);
    let visible_entries = visible.as_array().unwrap();
    assert_eq!(visible_entries.len(), 7);
    assert!(
        entries_named(visible_entries, &setup.hidden_name).is_empty(),
        "hidden system component was visible without --include-hidden: {visible}"
    );

    let export_path = temp.path().join("inventory-export.json");
    let operation = cli_json(&[
        "inventory",
        "export",
        "--include-hidden",
        "--format",
        "json",
        "--output",
        &export_path.display().to_string(),
        "--inventory-fixture",
        &fixture.display().to_string(),
    ]);
    assert_eq!(operation["status"].as_str(), Some("exported"));
    assert_eq!(operation["entries"].as_u64(), Some(8));
    let exported: serde_json::Value =
        serde_json::from_slice(&std::fs::read(&export_path).unwrap()).unwrap();
    assert_eq!(exported["kind"], "wcleaner.inventory.shareable");
    assert_eq!(exported["shareable"], true);
    assert_eq!(exported["entries"].as_array().map(Vec::len), Some(8));
    for entry in exported["entries"].as_array().unwrap() {
        assert!(entry.get("install_location").is_none());
        assert!(entry.get("uninstall_command").is_none());
        assert!(entry.get("registry_key").is_none());
        assert!(entry.get("owner_sid").is_none());
    }
    let full_export_path = temp.path().join("inventory-export-full.json");
    let full_operation = cli_json(&[
        "inventory",
        "export",
        "--include-hidden",
        "--include-private-details",
        "--format",
        "json",
        "--output",
        &full_export_path.display().to_string(),
        "--inventory-fixture",
        &fixture.display().to_string(),
    ]);
    assert_eq!(full_operation["json_profile"].as_str(), Some("machine-use"));
    assert!(full_operation["warning"].as_str().is_some());
    let full_exported: serde_json::Value =
        serde_json::from_slice(&std::fs::read(&full_export_path).unwrap()).unwrap();
    assert_eq!(full_exported.as_array().map(Vec::len), Some(8));
    assert_eq!(
        std::fs::read(&fixture).unwrap(),
        before,
        "read-only inventory changed its fixture input"
    );
    assert!(
        !setup.maintenance_marker.exists(),
        "inventory export executed the registered maintenance command"
    );
}

#[test]
fn cli_msi_maintenance_inspection_is_read_only_and_context_honest() {
    let temp = tempfile::tempdir().unwrap();
    let setup = fixture_setup(&temp);
    let fixture = write_fixture(&temp, &setup.document);
    let before = std::fs::read(&fixture).unwrap();
    let entries = cli_json(&[
        "inventory",
        "list",
        "--format",
        "json",
        "--inventory-fixture",
        &fixture.display().to_string(),
    ]);
    let machine = entries_named(entries.as_array().unwrap(), &setup.machine_name)[0];
    let stable_id = machine["stable_id"].as_str().unwrap();

    let operation = cli_json(&[
        "inventory",
        "maintenance",
        "--stable-id",
        stable_id,
        "--inventory-fixture",
        &fixture.display().to_string(),
    ]);

    assert_eq!(operation["read_only"].as_bool(), Some(true));
    assert_eq!(operation["mutation_enabled"].as_bool(), Some(false));
    assert_eq!(
        operation["evidence_source"].as_str(),
        Some("discovery_fixture")
    );
    assert_eq!(operation["msi_registration_count"].as_u64(), Some(1));
    assert_eq!(
        operation["multiple_install_contexts"].as_bool(),
        Some(false)
    );
    assert_eq!(operation["missing_cached_packages"].as_u64(), Some(0));
    assert_eq!(operation["unknown_cached_packages"].as_u64(), Some(0));
    assert!(operation["inspection_error"].is_null());
    let installations = operation["msi_installations"].as_array().unwrap();
    assert_eq!(installations.len(), 1);
    assert_eq!(installations[0]["context"].as_str(), Some("machine"));
    assert_eq!(
        installations[0]["local_package_exists"].as_bool(),
        Some(true)
    );
    assert_eq!(
        operation["actions"]["repair"]["supported"].as_bool(),
        Some(true)
    );
    assert_eq!(
        operation["actions"]["forced_msi_removal"]["supported"].as_bool(),
        Some(true)
    );
    assert_eq!(
        operation["actions"]["standard_removal"]["supported"].as_bool(),
        Some(true),
        "the fixture uses an explicit /x uninstall command"
    );
    assert!(
        operation["recovery_options"]
            .as_array()
            .is_some_and(|options| {
                options.iter().any(|option| {
                    option
                        .as_str()
                        .is_some_and(|text| text.contains("explicit review and backup"))
                })
            }),
        "missing recovery guidance: {operation}"
    );
    assert_eq!(std::fs::read(&fixture).unwrap(), before);
    assert!(
        !setup.maintenance_marker.exists(),
        "maintenance inspection executed a registered command"
    );
}

#[test]
fn cli_msi_maintenance_reports_missing_cached_installer_from_fixture() {
    let temp = tempfile::tempdir().unwrap();
    let product = "{33333333-3333-4333-8333-333333333333}";
    let install_location = temp.path().join("installed-missing-cache");
    std::fs::create_dir_all(&install_location).unwrap();
    let missing_package = temp.path().join("missing-cache").join("fixture.msi");
    let document = DesktopInstallDiscoveryFixture::new(machine_msi_fixture_records(
        product,
        "WCleaner Missing Cache MSI Fixture",
        "1.0.0",
        &install_location,
        &missing_package,
    ));
    let fixture = write_fixture(&temp, &document);
    let before = std::fs::read(&fixture).unwrap();
    let entries = cli_json(&[
        "inventory",
        "list",
        "--format",
        "json",
        "--inventory-fixture",
        &fixture.display().to_string(),
    ]);
    let stable_id = entries.as_array().unwrap()[0]["stable_id"]
        .as_str()
        .unwrap();

    let operation = cli_json(&[
        "inventory",
        "maintenance",
        "--stable-id",
        stable_id,
        "--inventory-fixture",
        &fixture.display().to_string(),
    ]);

    assert_eq!(
        operation["evidence_source"].as_str(),
        Some("discovery_fixture")
    );
    assert_eq!(operation["msi_registration_count"].as_u64(), Some(1));
    assert_eq!(operation["missing_cached_packages"].as_u64(), Some(1));
    let installations = operation["msi_installations"].as_array().unwrap();
    assert_eq!(installations.len(), 1);
    assert_eq!(
        installations[0]["local_package_exists"].as_bool(),
        Some(false)
    );
    assert_eq!(
        operation["actions"]["repair"]["supported"].as_bool(),
        Some(true)
    );
    assert!(
        operation["actions"]["repair"]["reason"]
            .as_str()
            .is_some_and(|reason| reason.contains("cached installer evidence is missing")),
        "missing-cache repair reason is unclear: {operation}"
    );
    assert_eq!(
        operation["actions"]["forced_msi_removal"]["supported"].as_bool(),
        Some(true)
    );
    assert!(
        operation["actions"]["forced_msi_removal"]["reason"]
            .as_str()
            .is_some_and(|reason| reason.contains("missing cached-installer evidence")),
        "missing-cache forced-removal reason is unclear: {operation}"
    );
    assert!(
        operation["recovery_options"]
            .as_array()
            .is_some_and(|options| options.iter().any(|option| {
                option.as_str().is_some_and(|text| {
                    text.contains("cached installer package evidence is missing")
                        && text.contains("never treat hiding the listing as removal")
                })
            })),
        "missing-cache recovery guidance is unclear: {operation}"
    );
    assert_eq!(std::fs::read(&fixture).unwrap(), before);
    assert!(!missing_package.exists());
}

#[test]
fn cli_msi_maintenance_fixture_keeps_unregistered_product_unsupported() {
    let temp = tempfile::tempdir().unwrap();
    let product = "{44444444-4444-4444-8444-444444444444}";
    let install_location = temp.path().join("installed-unregistered");
    std::fs::create_dir_all(&install_location).unwrap();
    let cached_package = temp.path().join("unregistered-cache.msi");
    std::fs::write(
        &cached_package,
        "cache file alone is not installation evidence",
    )
    .unwrap();
    let records = machine_msi_fixture_records(
        product,
        "WCleaner Unregistered MSI Fixture",
        "1.0.0",
        &install_location,
        &cached_package,
    )
    .into_iter()
    .filter(|record| matches!(record, DesktopInstallSourceRecord::UninstallRegistry { .. }))
    .collect::<Vec<_>>();
    let document = DesktopInstallDiscoveryFixture::new(records);
    let fixture = write_fixture(&temp, &document);
    let entries = cli_json(&[
        "inventory",
        "list",
        "--format",
        "json",
        "--inventory-fixture",
        &fixture.display().to_string(),
    ]);
    let stable_id = entries.as_array().unwrap()[0]["stable_id"]
        .as_str()
        .unwrap();

    let operation = cli_json(&[
        "inventory",
        "maintenance",
        "--stable-id",
        stable_id,
        "--inventory-fixture",
        &fixture.display().to_string(),
    ]);

    assert_eq!(operation["msi_registration_count"].as_u64(), Some(0));
    assert_eq!(
        operation["exact_context_resolution"].as_bool(),
        Some(false),
        "an unregistered product must not be reported as exactly resolved: {operation}"
    );
    assert_eq!(
        operation["actions"]["repair"]["supported"].as_bool(),
        Some(false)
    );
    assert!(
        operation["actions"]["repair"]["reason"]
            .as_str()
            .is_some_and(|reason| reason.contains("not enumerated")),
        "unregistered repair reason is unclear: {operation}"
    );
    assert_eq!(
        operation["actions"]["forced_msi_removal"]["supported"].as_bool(),
        Some(false)
    );
    assert!(
        operation["recovery_options"]
            .as_array()
            .is_some_and(|options| options.iter().any(|option| {
                option
                    .as_str()
                    .is_some_and(|text| text.contains("not enumerated"))
            })),
        "unregistered recovery guidance is missing: {operation}"
    );
}

#[test]
fn cli_msi_maintenance_separates_side_by_side_product_versions() {
    let temp = tempfile::tempdir().unwrap();
    let product_v1 = "{AAAAAAAA-AAAA-4AAA-8AAA-AAAAAAAAAAAA}";
    let product_v2 = "{BBBBBBBB-BBBB-4BBB-8BBB-BBBBBBBBBBBB}";
    let display_name = "WCleaner Versioned MSI Fixture";
    let mut records = Vec::new();
    for (product, version, leaf) in [
        (product_v1, "1.0.0", "version-one"),
        (product_v2, "2.0.0", "version-two"),
    ] {
        let install_location = temp.path().join(leaf).join("install");
        std::fs::create_dir_all(&install_location).unwrap();
        let cached_package = temp.path().join(leaf).join("cached.msi");
        std::fs::write(&cached_package, "synthetic cached installer evidence").unwrap();
        records.extend(machine_msi_fixture_records(
            product,
            display_name,
            version,
            &install_location,
            &cached_package,
        ));
    }
    let document = DesktopInstallDiscoveryFixture::new(records);
    let fixture = write_fixture(&temp, &document);
    let entries = cli_json(&[
        "inventory",
        "list",
        "--format",
        "json",
        "--inventory-fixture",
        &fixture.display().to_string(),
    ]);
    let versioned = entries_named(entries.as_array().unwrap(), display_name);
    assert_eq!(
        versioned.len(),
        2,
        "side-by-side versions merged: {entries}"
    );
    let version_one = versioned
        .iter()
        .find(|entry| entry["version"].as_str() == Some("1.0.0"))
        .unwrap();
    let stable_id = version_one["stable_id"].as_str().unwrap();

    let operation = cli_json(&[
        "inventory",
        "maintenance",
        "--stable-id",
        stable_id,
        "--inventory-fixture",
        &fixture.display().to_string(),
    ]);

    assert_eq!(operation["product_id"].as_str(), Some(product_v1));
    assert_eq!(operation["msi_registration_count"].as_u64(), Some(1));
    let installations = operation["msi_installations"].as_array().unwrap();
    assert_eq!(installations.len(), 1);
    assert_eq!(installations[0]["product_id"].as_str(), Some(product_v1));
    assert_eq!(installations[0]["version"].as_str(), Some("1.0.0"));
    assert!(
        !operation.to_string().contains(product_v2),
        "maintenance evidence conflated side-by-side versions: {operation}"
    );
    assert_eq!(
        operation["actions"]["forced_msi_removal"]["supported"].as_bool(),
        Some(true)
    );
}

#[test]
fn cli_msi_maintenance_marks_foreign_user_context_unsupported() {
    let temp = tempfile::tempdir().unwrap();
    let product = "{DDDDDDDD-DDDD-4DDD-8DDD-DDDDDDDDDDDD}";
    let display_name = "WCleaner Foreign User MSI Fixture";
    let install_location = temp.path().join("foreign-user-install");
    std::fs::create_dir_all(&install_location).unwrap();
    let cached_package = temp.path().join("foreign-user-cache.msi");
    std::fs::write(&cached_package, "synthetic cached installer evidence").unwrap();
    let mut document = DesktopInstallDiscoveryFixture::new(user_msi_fixture_records(
        product,
        display_name,
        &install_location,
        &cached_package,
        USER_A_SID,
    ));
    document.execution_user_sid = Some(USER_B_SID.into());
    let fixture = write_fixture(&temp, &document);
    let entries = cli_json(&[
        "inventory",
        "list",
        "--format",
        "json",
        "--inventory-fixture",
        &fixture.display().to_string(),
    ]);
    let stable_id = entries.as_array().unwrap()[0]["stable_id"]
        .as_str()
        .unwrap();

    let operation = cli_json(&[
        "inventory",
        "maintenance",
        "--stable-id",
        stable_id,
        "--inventory-fixture",
        &fixture.display().to_string(),
    ]);

    assert_eq!(operation["msi_registration_count"].as_u64(), Some(1));
    assert_eq!(operation["foreign_user_context"].as_bool(), Some(true));
    assert_eq!(
        operation["exact_context_resolution"].as_bool(),
        Some(true),
        "a single foreign-user context is exact evidence even though this account must not use it: {operation}"
    );
    assert_eq!(
        operation["actions"]["repair"]["supported"].as_bool(),
        Some(false)
    );
    assert!(
        operation["actions"]["repair"]["reason"]
            .as_str()
            .is_some_and(|reason| reason.contains("different user")),
        "foreign-user repair reason is unclear: {operation}"
    );
    assert_eq!(
        operation["actions"]["forced_msi_removal"]["supported"].as_bool(),
        Some(false)
    );
    assert!(
        operation["actions"]["forced_msi_removal"]["reason"]
            .as_str()
            .is_some_and(|reason| reason.contains("different user")),
        "foreign-user forced-removal reason is unclear: {operation}"
    );
    assert!(
        operation["recovery_options"]
            .as_array()
            .is_some_and(|options| options.iter().any(|option| {
                option
                    .as_str()
                    .is_some_and(|text| text.contains("different user's install context"))
            })),
        "foreign-user recovery guidance is missing: {operation}"
    );
}

#[test]
fn cli_msi_maintenance_marks_matching_user_context_supported() {
    let temp = tempfile::tempdir().unwrap();
    let product = "{EEEEEEEE-EEEE-4EEE-8EEE-EEEEEEEEEEEE}";
    let display_name = "WCleaner Matching User MSI Fixture";
    let install_location = temp.path().join("matching-user-install");
    std::fs::create_dir_all(&install_location).unwrap();
    let cached_package = temp.path().join("matching-user-cache.msi");
    std::fs::write(&cached_package, "synthetic cached installer evidence").unwrap();
    let mut document = DesktopInstallDiscoveryFixture::new(user_msi_fixture_records(
        product,
        display_name,
        &install_location,
        &cached_package,
        USER_A_SID,
    ));
    document.execution_user_sid = Some(USER_A_SID.into());
    let fixture = write_fixture(&temp, &document);
    let entries = cli_json(&[
        "inventory",
        "list",
        "--format",
        "json",
        "--inventory-fixture",
        &fixture.display().to_string(),
    ]);
    let stable_id = entries.as_array().unwrap()[0]["stable_id"]
        .as_str()
        .unwrap();

    let operation = cli_json(&[
        "inventory",
        "maintenance",
        "--stable-id",
        stable_id,
        "--inventory-fixture",
        &fixture.display().to_string(),
    ]);

    assert_eq!(operation["msi_registration_count"].as_u64(), Some(1));
    assert_eq!(
        operation["msi_context_enumeration_complete"].as_bool(),
        Some(true)
    );
    assert_eq!(operation["exact_context_resolution"].as_bool(), Some(true));
    assert_eq!(operation["foreign_user_context"].as_bool(), Some(false));
    assert_eq!(
        operation["actions"]["repair"]["supported"].as_bool(),
        Some(true)
    );
    assert_eq!(
        operation["actions"]["forced_msi_removal"]["supported"].as_bool(),
        Some(true)
    );
    let invocation = &operation["actions"]["forced_msi_removal"]["invocation"];
    let program = invocation["program"].as_str().unwrap();
    assert!(
        program
            .to_ascii_lowercase()
            .ends_with(r"system32\msiexec.exe")
            || program
                .to_ascii_lowercase()
                .ends_with(r"sysnative\msiexec.exe"),
        "forced MSI plan does not use the fixed system installer binary: {operation}"
    );
    assert_eq!(
        invocation["msi_product_code"].as_str(),
        Some(product),
        "forced MSI plan did not canonicalize the fixture product code: {operation}"
    );
    assert_eq!(
        invocation["arguments"],
        serde_json::json!([format!("/x{product}"), "/qn", "/norestart"]),
        "forced MSI plan must be non-interactive and restart-suppressed: {operation}"
    );
}

#[test]
fn cli_msi_maintenance_incomplete_context_enumeration_fails_closed() {
    let temp = tempfile::tempdir().unwrap();
    let product = "{FFFFFFFF-FFFF-4FFF-8FFF-FFFFFFFFFFFF}";
    let install_location = temp.path().join("incomplete-context-install");
    std::fs::create_dir_all(&install_location).unwrap();
    let cached_package = temp.path().join("incomplete-context-cache.msi");
    std::fs::write(&cached_package, "synthetic cached installer evidence").unwrap();
    let mut document = DesktopInstallDiscoveryFixture::new(machine_msi_fixture_records(
        product,
        "WCleaner Incomplete Context MSI Fixture",
        "1.0.0",
        &install_location,
        &cached_package,
    ));
    document.msi_enumeration_issues.push(MsiEnumerationIssue {
        context: MsiInstallContext::UserUnmanaged,
        user_scope: MsiEnumerationUserScope::AllUsers,
        status: 5,
    });
    let fixture = write_fixture(&temp, &document);
    let entries = cli_json(&[
        "inventory",
        "list",
        "--format",
        "json",
        "--inventory-fixture",
        &fixture.display().to_string(),
    ]);
    let stable_id = entries.as_array().unwrap()[0]["stable_id"]
        .as_str()
        .unwrap();

    let operation = cli_json(&[
        "inventory",
        "maintenance",
        "--stable-id",
        stable_id,
        "--inventory-fixture",
        &fixture.display().to_string(),
    ]);

    assert_eq!(operation["msi_registration_count"].as_u64(), Some(1));
    assert_eq!(
        operation["msi_context_enumeration_complete"].as_bool(),
        Some(false)
    );
    assert_eq!(operation["exact_context_resolution"].as_bool(), Some(false));
    assert_eq!(
        operation["msi_context_enumeration_issues"][0]["status"].as_u64(),
        Some(5)
    );
    assert_eq!(
        operation["actions"]["repair"]["supported"].as_bool(),
        Some(false)
    );
    assert!(
        operation["actions"]["repair"]["reason"]
            .as_str()
            .is_some_and(|reason| reason.contains("context resolution is incomplete")),
        "incomplete-enumeration repair reason is unclear: {operation}"
    );
    assert_eq!(
        operation["actions"]["forced_msi_removal"]["supported"].as_bool(),
        Some(false)
    );
    assert!(
        operation["actions"]["forced_msi_removal"]["reason"]
            .as_str()
            .is_some_and(|reason| reason.contains("context enumeration is incomplete")),
        "incomplete-enumeration forced-removal reason is unclear: {operation}"
    );
    assert!(
        operation["actions"]["forced_msi_removal"]["invocation"].is_null(),
        "unsupported forced removal exposed an executable invocation: {operation}"
    );
    assert!(
        operation["recovery_options"]
            .as_array()
            .is_some_and(|options| options.iter().any(|option| {
                option.as_str().is_some_and(|text| {
                    text.contains("context enumeration is incomplete")
                        && text.contains("instead of guessing")
                })
            })),
        "incomplete-enumeration recovery guidance is missing: {operation}"
    );
}

#[test]
fn cli_msi_maintenance_marks_multiple_contexts_ambiguous() {
    let temp = tempfile::tempdir().unwrap();
    let product = "{CCCCCCCC-CCCC-4CCC-8CCC-CCCCCCCCCCCC}";
    let display_name = "WCleaner Multi-Context MSI Fixture";
    let machine_install = temp.path().join("machine-install");
    std::fs::create_dir_all(&machine_install).unwrap();
    let machine_cache = temp.path().join("machine-cache.msi");
    std::fs::write(&machine_cache, "synthetic cached installer evidence").unwrap();
    let mut records = machine_msi_fixture_records(
        product,
        display_name,
        "1.0.0",
        &machine_install,
        &machine_cache,
    );
    let user_install = temp.path().join("user-install");
    std::fs::create_dir_all(&user_install).unwrap();
    let user_cache = temp.path().join("user-cache.msi");
    std::fs::write(&user_cache, "synthetic cached installer evidence").unwrap();
    records.push(DesktopInstallSourceRecord::MsiProduct {
        product_id: product.into(),
        context: MsiInstallContext::UserUnmanaged,
        owner_sid: Some(USER_A_SID.into()),
        display_name: display_name.into(),
        version: Some("1.0.0".into()),
        publisher: Some("WCleaner Fixture Publisher".into()),
        install_location: Some(user_install.display().to_string()),
        local_package: Some(user_cache.display().to_string()),
    });
    let document = DesktopInstallDiscoveryFixture::new(records);
    let fixture = write_fixture(&temp, &document);
    let entries = cli_json(&[
        "inventory",
        "list",
        "--format",
        "json",
        "--inventory-fixture",
        &fixture.display().to_string(),
    ]);
    let machine = entries_named(entries.as_array().unwrap(), display_name)
        .into_iter()
        .find(|entry| entry["account_scope"].as_str() == Some("Machine"))
        .unwrap();
    let stable_id = machine["stable_id"].as_str().unwrap();

    let operation = cli_json(&[
        "inventory",
        "maintenance",
        "--stable-id",
        stable_id,
        "--inventory-fixture",
        &fixture.display().to_string(),
    ]);

    assert_eq!(operation["msi_registration_count"].as_u64(), Some(2));
    assert_eq!(operation["multiple_install_contexts"].as_bool(), Some(true));
    assert_eq!(
        operation["exact_context_resolution"].as_bool(),
        Some(false),
        "multiple install contexts must not be reported as exact resolution: {operation}"
    );
    assert_eq!(
        operation["actions"]["repair"]["supported"].as_bool(),
        Some(false)
    );
    assert!(
        operation["actions"]["repair"]["reason"]
            .as_str()
            .is_some_and(|reason| reason.contains("multiple install contexts")),
        "multi-context repair reason is unclear: {operation}"
    );
    assert_eq!(
        operation["actions"]["forced_msi_removal"]["supported"].as_bool(),
        Some(false)
    );
    assert!(
        operation["actions"]["forced_msi_removal"]["reason"]
            .as_str()
            .is_some_and(|reason| reason.contains("exact context-specific execution")),
        "multi-context forced-removal reason is unclear: {operation}"
    );
    assert!(
        operation["recovery_options"]
            .as_array()
            .is_some_and(|options| options.iter().any(|option| {
                option.as_str().is_some_and(|text| {
                    text.contains("resolve the exact machine/owning-user context")
                })
            })),
        "multi-context recovery guidance is missing: {operation}"
    );
}

#[test]
fn cli_msi_vendor_plans_canonicalize_installer_and_forced_product_removal() {
    let temp = tempfile::tempdir().unwrap();
    let product = "{66666666-6666-4666-8666-666666666666}";
    let install_location = temp.path().join("forced-plan-install");
    std::fs::create_dir_all(&install_location).unwrap();
    let cached_package = temp.path().join("forced-plan-cache.msi");
    std::fs::write(&cached_package, "synthetic cached installer evidence").unwrap();
    let mut records = machine_msi_fixture_records(
        product,
        "WCleaner Forced MSI Plan Fixture",
        "1.0.0",
        &install_location,
        &cached_package,
    );
    for record in &mut records {
        if let DesktopInstallSourceRecord::UninstallRegistry {
            uninstall_command, ..
        } = record
        {
            *uninstall_command = Some(format!("msiexec.exe /i{product}"));
        }
    }
    let document = DesktopInstallDiscoveryFixture::new(records);
    let fixture = write_fixture(&temp, &document);
    let entries = cli_json(&[
        "inventory",
        "list",
        "--format",
        "json",
        "--inventory-fixture",
        &fixture.display().to_string(),
    ]);
    let stable_id = entries.as_array().unwrap()[0]["stable_id"]
        .as_str()
        .unwrap();

    let plan = cli_json(&[
        "uninstall",
        "plan-vendor-batch",
        "--stable-id",
        stable_id,
        "--forced-msi",
        "--inventory-fixture",
        &fixture.display().to_string(),
    ]);

    assert_eq!(plan["scan_only"].as_bool(), Some(true));
    assert_eq!(plan["mutation_enabled"].as_bool(), Some(false));
    assert_eq!(plan["forced_msi"].as_bool(), Some(true));
    let invocation = &plan["items"][0]["invocation"];
    let program = invocation["program"].as_str().unwrap();
    assert!(
        program
            .to_ascii_lowercase()
            .ends_with(r"system32\msiexec.exe")
            || program
                .to_ascii_lowercase()
                .ends_with(r"sysnative\msiexec.exe"),
        "forced MSI plan does not use the fixed system installer binary: {plan}"
    );
    assert_eq!(invocation["msi_product_code"].as_str(), Some(product));
    assert_eq!(
        invocation["arguments"],
        serde_json::json!([format!("/x{product}"), "/qn", "/norestart"]),
        "forced MSI planning reused repair/modify input or omitted safety flags: {plan}"
    );
    assert_eq!(invocation["windows_installer"].as_bool(), Some(true));
    assert_eq!(invocation["quiet_command"].as_bool(), Some(true));

    let standard_document = DesktopInstallDiscoveryFixture::new(machine_msi_fixture_records(
        product,
        "WCleaner Forced MSI Plan Fixture",
        "1.0.0",
        &install_location,
        &cached_package,
    ));
    let fixture = write_fixture(&temp, &standard_document);
    let entries = cli_json(&[
        "inventory",
        "list",
        "--format",
        "json",
        "--inventory-fixture",
        &fixture.display().to_string(),
    ]);
    let stable_id = entries.as_array().unwrap()[0]["stable_id"]
        .as_str()
        .unwrap();
    let standard_plan = cli_json(&[
        "uninstall",
        "plan-vendor-batch",
        "--stable-id",
        stable_id,
        "--inventory-fixture",
        &fixture.display().to_string(),
    ]);
    let standard_invocation = &standard_plan["items"][0]["invocation"];
    let standard_program = standard_invocation["program"].as_str().unwrap();
    assert!(
        standard_program
            .to_ascii_lowercase()
            .ends_with(r"system32\msiexec.exe")
            || standard_program
                .to_ascii_lowercase()
                .ends_with(r"sysnative\msiexec.exe"),
        "standard MSI plan does not use the fixed system installer binary: {standard_plan}"
    );
    assert_eq!(
        standard_invocation["windows_installer"].as_bool(),
        Some(true)
    );
    assert_eq!(
        standard_invocation["arguments"],
        serde_json::json!([format!("/x{product}")]),
        "standard MSI planning must preserve the reviewed uninstall arguments: {standard_plan}"
    );
}

#[test]
fn cli_rejects_unsupported_desktop_inventory_fixture_schema() {
    let temp = tempfile::tempdir().unwrap();
    let fixture = temp.path().join("unsupported-schema.json");
    std::fs::write(
        &fixture,
        serde_json::to_vec_pretty(&json!({
            "schema_version": 999,
            "source_records": []
        }))
        .unwrap(),
    )
    .unwrap();

    let output = cli_output(&[
        "inventory",
        "list",
        "--format",
        "json",
        "--inventory-fixture",
        &fixture.display().to_string(),
    ]);

    assert!(!output.status.success());
    let stderr: serde_json::Value = serde_json::from_slice(&output.stderr).unwrap();
    assert_eq!(stderr["error"]["exit_code"].as_u64(), Some(4));
    assert!(
        stderr["error"]["message"].as_str().is_some_and(
            |message| message.contains("unsupported desktop install discovery fixture schema")
        ),
        "unexpected stderr: {stderr}"
    );
}

fn forced_scan_record(
    display_name: &str,
    child: &str,
    view: RegistryView,
    install_location: &Path,
) -> DesktopInstallSourceRecord {
    DesktopInstallSourceRecord::UninstallRegistry {
        registry_key: uninstall_key("HKCU", child),
        registry_view: view,
        display_name: display_name.into(),
        version: Some("1.0.0".into()),
        publisher: Some("WCleaner Fixture Publisher".into()),
        install_location: Some(install_location.display().to_string()),
        uninstall_command: Some(
            r"C:\WCleanerDefinitelyMissing\broken-uninstaller.exe /uninstall".into(),
        ),
        quiet_uninstall_command: None,
        product_id: None,
        owner_sid: None,
        size_bytes: None,
        system_component: false,
    }
}

fn forced_trace_log() -> wcleaner_trace_library::TraceLog {
    wcleaner_trace_library::TraceLog {
        schema_version: wcleaner_trace_library::TRACE_LOG_SCHEMA_VERSION,
        log_id: "broken-app-fixture-1".into(),
        display_name: "Broken App Fixture".into(),
        product_id: Some("broken-app-fixture".into()),
        version: Some("1.0.0".into()),
        created_epoch_seconds: 100,
        icon: None,
        normalized_trace: wcleaner_tracing::NormalizedTrace {
            schema_version: wcleaner_tracing::TRACE_SCHEMA_VERSION,
            trace_id: "trace-broken-app-fixture-1".into(),
            architecture: wcleaner_tracing::TraceArchitecture::X64,
            os: wcleaner_tracing::TraceOs {
                product: "Windows".into(),
                version: "10.0".into(),
                build: 20348,
            },
            records: vec![wcleaner_tracing::NormalizedTraceRecord {
                sequence: 1,
                operation: wcleaner_tracing::NormalizedOperation::Create,
                target: wcleaner_tracing::NormalizedTarget::RegistryKey {
                    key_path: r"HKCU\Software\BrokenAppFixture".into(),
                    view: RegistryView::X64,
                },
                before_state: Some(wcleaner_tracing::TraceBeforeState::Absent),
                ownership_confidence: wcleaner_core::Confidence::High,
                shared_resource: false,
                metadata: Default::default(),
                disposition: wcleaner_tracing::ReplayDisposition::Automatic,
                review_reasons: Vec::new(),
            }],
            replay: wcleaner_tracing::ReplaySummary {
                automatic: 1,
                requires_review: 0,
                blocked: 0,
                can_auto_apply: true,
            },
        },
    }
}

fn contoso_widget_log_id(version: &str) -> String {
    format!("contoso-widget-{}", version.replace('.', "-"))
}

fn contoso_trace_log(version: &str) -> wcleaner_trace_library::TraceLog {
    let mut log = forced_trace_log();
    log.log_id = contoso_widget_log_id(version);
    log.display_name = "Contoso Widget".into();
    log.product_id = Some("contoso-widget".into());
    log.version = Some(version.into());
    log.normalized_trace.trace_id = format!("local-trace-{}", log.log_id);
    if let wcleaner_tracing::NormalizedTarget::RegistryKey { key_path, .. } =
        &mut log.normalized_trace.records[0].target
    {
        *key_path = r"HKCU\Software\ContosoWidget".into();
    }
    log
}

fn install_contoso_local_trace_log(localappdata: &Path, version: &str) -> PathBuf {
    let library_root = localappdata.join("WCleaner").join("TraceLibrary");
    let library = wcleaner_trace_library::TraceLibrary::new(&library_root);
    library.install_log(&contoso_trace_log(version)).unwrap();
    library_root
}

#[test]
fn cli_trace_plan_resolves_exact_log_name_and_rejects_ambiguity() {
    let temp = tempfile::tempdir().unwrap();
    let library_root = temp.path().join("trace-library");
    let library = wcleaner_trace_library::TraceLibrary::new(&library_root);
    library.install_log(&forced_trace_log()).unwrap();
    let library_arg = library_root.display().to_string();

    let output = cli_output(&[
        "trace",
        "plan-uninstall",
        "--log-name",
        "broken app fixture",
        "--library",
        &library_arg,
    ]);
    assert!(
        output.status.success(),
        "log-name plan failed: {}",
        String::from_utf8_lossy(&output.stderr)
    );
    let stdout: serde_json::Value = serde_json::from_slice(&output.stdout).unwrap();
    assert_eq!(stdout["log_id"].as_str(), Some("broken-app-fixture-1"));
    assert_eq!(stdout["read_only"].as_bool(), Some(true));

    let by_id = cli_output(&[
        "trace",
        "plan-uninstall",
        "--log-id",
        "broken-app-fixture-1",
        "--library",
        &library_arg,
    ]);
    assert!(
        by_id.status.success(),
        "log-id plan regressed: {}",
        String::from_utf8_lossy(&by_id.stderr)
    );

    let mut duplicate = forced_trace_log();
    duplicate.log_id = "broken-app-fixture-duplicate".into();
    duplicate.normalized_trace.trace_id = "trace-broken-app-fixture-duplicate".into();
    library.install_log(&duplicate).unwrap();
    let ambiguous = cli_output(&[
        "trace",
        "plan-uninstall",
        "--log-name",
        "Broken App Fixture",
        "--library",
        &library_arg,
    ]);
    assert_eq!(ambiguous.status.code(), Some(4));
    let stderr: serde_json::Value = serde_json::from_slice(&ambiguous.stderr).unwrap();
    assert_eq!(stderr["error"]["class"].as_str(), Some("target_invalid"));
    assert!(
        stderr["error"]["message"]
            .as_str()
            .is_some_and(|message| message.contains("exactly one log")),
        "unexpected ambiguity error: {stderr}"
    );
}

#[test]
fn cli_revo_traced_uninstall_and_hunter_aliases_translate_without_mutation() {
    let temp = tempfile::tempdir().unwrap();
    let empty_library = temp.path().join("empty-trace-library");
    let empty_library_arg = empty_library.display().to_string();
    let missing_name = cli_output(&[
        "/tu",
        "WCleaner Definitely Missing Trace Name",
        "--approve",
        "--library",
        &empty_library_arg,
    ]);
    assert_eq!(missing_name.status.code(), Some(4));
    let stderr: serde_json::Value = serde_json::from_slice(&missing_name.stderr).unwrap();
    assert_eq!(stderr["error"]["class"].as_str(), Some("target_invalid"));
    assert!(
        stderr["error"]["message"]
            .as_str()
            .is_some_and(|message| message.contains("trace log name")),
        "unexpected /tu resolution error: {stderr}"
    );

    let missing_desktop = temp.path().join("missing-wcleaner-desktop.exe");
    let hunter = cli_output(&[
        "/hunter",
        "--desktop-path",
        &missing_desktop.display().to_string(),
    ]);
    assert_eq!(hunter.status.code(), Some(5));
    let stderr: serde_json::Value = serde_json::from_slice(&hunter.stderr).unwrap();
    assert!(
        stderr["error"]["message"]
            .as_str()
            .is_some_and(|message| message.contains("desktop executable is missing")),
        "unexpected /hunter translation error: {stderr}"
    );
}

#[test]
fn cli_revo_regular_uninstall_alias_scans_cross_checked_target_read_only() {
    let temp = tempfile::tempdir().unwrap();
    let app = temp.path().join("BrokenAppFixture");
    std::fs::create_dir_all(&app).unwrap();
    std::fs::write(app.join("payload.dat"), "fixture").unwrap();
    let document = DesktopInstallDiscoveryFixture::new(vec![forced_scan_record(
        "Broken App Fixture",
        "BrokenAppFixture",
        RegistryView::X64,
        &app,
    )]);
    let fixture = write_fixture(&temp, &document);
    let fixture_before = std::fs::read(&fixture).unwrap();
    let isolated_localappdata = temp.path().join("isolated-localappdata");
    std::fs::create_dir_all(&isolated_localappdata).unwrap();

    let scan = cli_json_with_localappdata(
        &[
            "/mu",
            "Broken App Fixture",
            "/path",
            &app.display().to_string(),
            "/mode",
            "Advanced",
            "/64",
            "--inventory-fixture",
            &fixture.display().to_string(),
        ],
        &isolated_localappdata,
    );
    assert_eq!(scan["scan_only"].as_bool(), Some(true));
    assert_eq!(scan["mutation_enabled"].as_bool(), Some(false));
    assert_eq!(scan["target_kind"].as_str(), Some("registered-install"));
    assert!(scan["file_scan"]["candidates"].as_u64().unwrap() >= 1);
    assert_eq!(std::fs::read(&fixture).unwrap(), fixture_before);
    assert_eq!(
        std::fs::read_to_string(app.join("payload.dat")).unwrap(),
        "fixture"
    );

    let trailing = format!("{}{}", app.display(), std::path::MAIN_SEPARATOR);
    let invalid = cli_output(&[
        "/mu",
        "Broken App Fixture",
        "/path",
        &trailing,
        "/mode",
        "Advanced",
        "/64",
    ]);
    assert_eq!(invalid.status.code(), Some(2));
    let stderr: serde_json::Value = serde_json::from_slice(&invalid.stderr).unwrap();
    assert_eq!(stderr["error"]["class"].as_str(), Some("syntax_error"));

    let execute_without_review = cli_output(&[
        "/mu",
        "Broken App Fixture",
        "/path",
        &app.display().to_string(),
        "/mode",
        "Advanced",
        "/64",
        "--execute",
    ]);
    assert_eq!(execute_without_review.status.code(), Some(2));
    let stderr: serde_json::Value = serde_json::from_slice(&execute_without_review.stderr).unwrap();
    assert_eq!(stderr["error"]["class"].as_str(), Some("syntax_error"));
    assert!(
        stderr["error"]["message"]
            .as_str()
            .is_some_and(|message| message.contains("--approval-fingerprint")),
        "unexpected execute-without-review error: {stderr}"
    );
}

#[test]
fn cli_forced_scan_fixture_covers_broken_apps_and_ambiguous_identities_read_only() {
    let temp = tempfile::tempdir().unwrap();
    let app = temp.path().join("BrokenAppFixture");
    let similar = temp.path().join("BrokenAppFixtureSimilar");
    std::fs::create_dir_all(app.join("logs")).unwrap();
    std::fs::create_dir_all(&similar).unwrap();
    std::fs::write(app.join("orphan.dat"), "partially removed payload").unwrap();
    std::fs::write(app.join("logs").join("old.log"), "log").unwrap();
    std::fs::write(app.join("BrokenAppFixture.exe"), "exe").unwrap();
    std::fs::write(similar.join("negative-control.txt"), "must survive").unwrap();

    let single = DesktopInstallDiscoveryFixture::new(vec![forced_scan_record(
        "Broken App Fixture",
        "BrokenAppFixture",
        RegistryView::X64,
        &app,
    )]);
    let fixture = write_fixture(&temp, &single);
    let fixture_before = std::fs::read(&fixture).unwrap();
    let isolated_localappdata = temp.path().join("isolated-localappdata");
    std::fs::create_dir_all(&isolated_localappdata).unwrap();
    let scan = cli_json_with_localappdata(
        &[
            "uninstall",
            "forced-scan",
            "--exact-name",
            "Broken App Fixture",
            "--inventory-fixture",
            &fixture.display().to_string(),
            "--intensity",
            "advanced",
        ],
        &isolated_localappdata,
    );
    assert_eq!(scan["scan_only"].as_bool(), Some(true));
    assert_eq!(scan["mutation_enabled"].as_bool(), Some(false));
    assert_eq!(scan["target_kind"].as_str(), Some("registered-install"));
    assert_eq!(scan["catalog_match"]["available"].as_bool(), Some(false));
    assert_eq!(
        scan["catalog_match"]["execution_authorized"].as_bool(),
        Some(false)
    );
    assert_eq!(
        scan["catalog_match"]["query"]["display_name"].as_str(),
        Some("Broken App Fixture")
    );
    assert!(scan["file_scan"]["candidates"].as_u64().unwrap() >= 3);
    assert!(
        scan["automatic_cleanup"]["candidate_count"]
            .as_u64()
            .unwrap()
            >= 1
    );
    assert!(
        !scan.to_string().contains("BrokenAppFixtureSimilar"),
        "similarly named negative-control directory was pulled into the scan: {scan}"
    );
    assert_eq!(std::fs::read(&fixture).unwrap(), fixture_before);

    let cross_checked = cli_json(&[
        "uninstall",
        "forced-scan",
        "--exact-name",
        "Broken App Fixture",
        "--path",
        &app.display().to_string(),
        "--bitness",
        "x64",
        "--inventory-fixture",
        &fixture.display().to_string(),
    ]);
    assert_eq!(cross_checked["scan_only"].as_bool(), Some(true));
    assert_eq!(
        cross_checked["target_kind"].as_str(),
        Some("registered-install")
    );

    let executable_cross_checked = cli_json(&[
        "uninstall",
        "forced-scan",
        "--exact-name",
        "Broken App Fixture",
        "--path",
        &app.join("BrokenAppFixture.exe").display().to_string(),
        "--bitness",
        "x64",
        "--inventory-fixture",
        &fixture.display().to_string(),
    ]);
    assert_eq!(
        executable_cross_checked["target_kind"].as_str(),
        Some("registered-install")
    );

    let data_file_cross_check = cli_output(&[
        "uninstall",
        "forced-scan",
        "--exact-name",
        "Broken App Fixture",
        "--path",
        &app.join("orphan.dat").display().to_string(),
        "--inventory-fixture",
        &fixture.display().to_string(),
    ]);
    assert_eq!(data_file_cross_check.status.code(), Some(4));
    let stderr: serde_json::Value = serde_json::from_slice(&data_file_cross_check.stderr).unwrap();
    assert!(
        stderr["error"]["message"]
            .as_str()
            .is_some_and(|message| message.contains("does not match inventory identity")),
        "non-executable file inside the install folder must not satisfy the executable cross-check: {stderr}"
    );

    let wrong_bitness = cli_output(&[
        "uninstall",
        "forced-scan",
        "--exact-name",
        "Broken App Fixture",
        "--bitness",
        "x86",
        "--inventory-fixture",
        &fixture.display().to_string(),
    ]);
    assert_eq!(wrong_bitness.status.code(), Some(4));
    let stderr: serde_json::Value = serde_json::from_slice(&wrong_bitness.stderr).unwrap();
    assert!(
        stderr["error"]["message"]
            .as_str()
            .is_some_and(|message| message.contains("outside the selected registry view")),
        "registered identity outside the selected bitness must not fall back to filesystem remnants: {stderr}"
    );

    let wrong_path = cli_output(&[
        "uninstall",
        "forced-scan",
        "--exact-name",
        "Broken App Fixture",
        "--path",
        &similar.display().to_string(),
        "--inventory-fixture",
        &fixture.display().to_string(),
    ]);
    assert_eq!(wrong_path.status.code(), Some(4));
    let stderr: serde_json::Value = serde_json::from_slice(&wrong_path.stderr).unwrap();
    assert!(
        stderr["error"]["message"]
            .as_str()
            .is_some_and(|message| message.contains("does not match inventory identity")),
        "unexpected path cross-check error: {stderr}"
    );

    let ambiguous_document = DesktopInstallDiscoveryFixture::new(vec![
        forced_scan_record(
            "Broken App Fixture",
            "BrokenAppFixture",
            RegistryView::X64,
            &app,
        ),
        forced_scan_record(
            "Broken App Fixture",
            "BrokenAppFixture32",
            RegistryView::X86,
            &app,
        ),
    ]);
    let ambiguous_fixture = temp.path().join("ambiguous-discovery.json");
    std::fs::write(
        &ambiguous_fixture,
        serde_json::to_vec_pretty(&ambiguous_document).unwrap(),
    )
    .unwrap();
    let ambiguous = cli_output(&[
        "uninstall",
        "forced-scan",
        "--exact-name",
        "Broken App Fixture",
        "--inventory-fixture",
        &ambiguous_fixture.display().to_string(),
    ]);
    assert!(!ambiguous.status.success());
    let stderr: serde_json::Value = serde_json::from_slice(&ambiguous.stderr).unwrap();
    assert_eq!(stderr["error"]["exit_code"].as_u64(), Some(4));
    assert!(
        stderr["error"]["message"]
            .as_str()
            .is_some_and(|message| message.contains("exactly one entry, found 2")),
        "unexpected ambiguity error: {stderr}"
    );

    let x86 = cli_json(&[
        "uninstall",
        "forced-scan",
        "--exact-name",
        "Broken App Fixture",
        "--bitness",
        "x86",
        "--inventory-fixture",
        &ambiguous_fixture.display().to_string(),
    ]);
    assert_eq!(x86["scan_only"].as_bool(), Some(true));
    assert_eq!(x86["target_kind"].as_str(), Some("registered-install"));
    assert!(x86["file_scan"]["candidates"].as_u64().unwrap() >= 3);

    let library_root = temp.path().join("trace-library");
    let library = wcleaner_trace_library::TraceLibrary::new(&library_root);
    library.install_log(&forced_trace_log()).unwrap();
    let lookup = cli_json(&[
        "uninstall",
        "forced-scan",
        "--exact-name",
        "Broken App Fixture",
        "--inventory-fixture",
        &fixture.display().to_string(),
        "--trace-log-query",
        "Broken App",
        "--trace-library",
        &library_root.display().to_string(),
    ]);
    assert_eq!(
        lookup["trace_log_lookup"]["read_only"].as_bool(),
        Some(true)
    );
    assert_eq!(lookup["trace_log_lookup"]["match_count"].as_u64(), Some(1));
    assert_eq!(
        lookup["trace_log_lookup"]["matches"][0]["log_id"].as_str(),
        Some("broken-app-fixture-1")
    );
    assert_eq!(
        lookup["trace_log_lookup"]["matches"][0]["display_name"].as_str(),
        Some("Broken App Fixture")
    );
}

#[test]
fn cli_forced_scan_unregistered_exact_name_discovers_unique_orphan_read_only() {
    let temp = tempfile::tempdir().unwrap();
    let env = ForcedScanIsolatedEnv::new(temp.path());
    let name = "WCleaner Unlisted Orphan Fixture";
    let search_root = temp.path().join("UnlistedOrphanSearchRoot");
    std::fs::create_dir_all(&search_root).unwrap();
    let orphan = search_root.join(name);
    std::fs::create_dir_all(&orphan).unwrap();
    std::fs::write(orphan.join("orphan.exe"), b"orphan").unwrap();
    std::fs::write(orphan.join("data.dat"), b"data").unwrap();
    let similar = search_root.join(format!("{name} Similar"));
    std::fs::create_dir_all(&similar).unwrap();
    std::fs::write(similar.join("negative-control.txt"), b"must survive").unwrap();
    let inventory = empty_inventory_fixture(&temp);
    let inventory_arg = inventory.display().to_string();
    let orphan_path = orphan.display().to_string();
    let search_root_arg = search_root.display().to_string();

    let report = cli_json_forced_env(
        &env,
        &[
            "uninstall",
            "forced-scan",
            "--exact-name",
            name,
            "--inventory-fixture",
            &inventory_arg,
            "--search-location",
            &search_root_arg,
        ],
    );

    assert_eq!(report["scan_only"].as_bool(), Some(true));
    assert_eq!(report["mutation_enabled"].as_bool(), Some(false));
    assert_eq!(report["account_scope"].as_str(), Some("CurrentUser"));
    assert_eq!(
        report["target_kind"].as_str(),
        Some("unregistered-exact-name")
    );
    assert_eq!(
        report["resolution"]["status"].as_str(),
        Some("resolved_unregistered_filesystem_candidate")
    );
    assert_eq!(report["target"]["match_kind"].as_str(), Some("Directory"));
    assert_eq!(
        report["target"]["path"].as_str(),
        Some(orphan_path.as_str())
    );
    assert_eq!(
        report["automatic_cleanup"]["candidate_count"].as_u64(),
        Some(2),
        "the recursive-looking orphan directory must project to its exact eligible leaves: {report}"
    );
    let orphan_targets = report["automatic_cleanup"]["targets"]
        .as_array()
        .expect("automatic cleanup targets");
    assert_eq!(orphan_targets.len(), 2);
    let orphan_target_text = serde_json::to_string(orphan_targets).unwrap();
    assert!(orphan_target_text.contains("data.dat"), "{report}");
    assert!(orphan_target_text.contains("orphan.exe"), "{report}");
    assert_eq!(
        report["automatic_cleanup"]["approval_fingerprint"]
            .as_str()
            .map(str::len),
        Some(64),
        "{report}"
    );
    let text = forced_report_text(&report);
    assert!(
        text.contains("wcleaner unlisted orphan fixture"),
        "exact orphan missing from scan: {report}"
    );
    assert!(
        !text.contains("wcleaner unlisted orphan fixture similar"),
        "similarly named sibling was incorrectly scanned: {report}"
    );
    assert_eq!(
        std::fs::read(orphan.join("data.dat")).unwrap(),
        b"data",
        "read-only scan changed the orphan fixture"
    );
    assert_eq!(
        std::fs::read(similar.join("negative-control.txt")).unwrap(),
        b"must survive"
    );

    let bitness_constrained = cli_output_forced_env(
        &env,
        &[
            "uninstall",
            "forced-scan",
            "--exact-name",
            name,
            "--bitness",
            "x86",
            "--inventory-fixture",
            &inventory_arg,
            "--search-location",
            &search_root_arg,
        ],
    );
    assert_eq!(bitness_constrained.status.code(), Some(4));
    let stderr: serde_json::Value = serde_json::from_slice(&bitness_constrained.stderr).unwrap();
    assert!(
        stderr["error"]["message"]
            .as_str()
            .is_some_and(|message| message.contains("cannot apply --bitness")),
        "unverifiable bitness constraints must fail closed for unregistered filesystem remnants: {stderr}"
    );
    assert_eq!(
        std::fs::read(orphan.join("data.dat")).unwrap(),
        b"data",
        "bitness failure changed the orphan fixture"
    );
}

#[test]
fn cli_forced_scan_unregistered_exact_name_matches_executable_stem_read_only() {
    let temp = tempfile::tempdir().unwrap();
    let env = ForcedScanIsolatedEnv::new(temp.path());
    let name = "WCleaner Exe Orphan Fixture";
    let executable_root = temp.path().join("ExecutableOrphanSearchRoot");
    let directory_root = temp.path().join("ExeSuffixDirectorySearchRoot");
    std::fs::create_dir_all(&executable_root).unwrap();
    std::fs::create_dir_all(&directory_root).unwrap();
    let executable = executable_root.join(format!("{name}.exe"));
    std::fs::write(&executable, b"orphan executable").unwrap();
    let similar = executable_root.join(format!("{name} Similar.exe"));
    std::fs::write(&similar, b"must survive").unwrap();
    let directory_with_exe_suffix = directory_root.join(format!("{name}.exe"));
    std::fs::create_dir_all(&directory_with_exe_suffix).unwrap();
    std::fs::write(
        directory_with_exe_suffix.join("negative-control.txt"),
        b"must survive",
    )
    .unwrap();
    let inventory = empty_inventory_fixture(&temp);
    let inventory_arg = inventory.display().to_string();
    let executable_path = executable.display().to_string();
    let executable_root_arg = executable_root.display().to_string();
    let directory_root_arg = directory_root.display().to_string();

    let report = cli_json_forced_env(
        &env,
        &[
            "uninstall",
            "forced-scan",
            "--exact-name",
            name,
            "--inventory-fixture",
            &inventory_arg,
            "--search-location",
            &executable_root_arg,
            "--search-location",
            &directory_root_arg,
        ],
    );

    assert_eq!(report["scan_only"].as_bool(), Some(true));
    assert_eq!(report["mutation_enabled"].as_bool(), Some(false));
    assert_eq!(
        report["target_kind"].as_str(),
        Some("unregistered-exact-name")
    );
    assert_eq!(report["target"]["match_kind"].as_str(), Some("Executable"));
    assert_eq!(
        report["target"]["path"].as_str(),
        Some(executable_path.as_str())
    );
    assert_eq!(
        report["automatic_cleanup"]["candidate_count"].as_u64(),
        Some(0),
        "an uncorroborated executable-only orphan must remain review evidence at Moderate intensity: {report}"
    );
    let text = forced_report_text(&report);
    assert!(
        text.contains("wcleaner exe orphan fixture.exe"),
        "exact executable orphan missing from scan: {report}"
    );
    assert!(
        !text.contains("wcleaner exe orphan fixture similar.exe"),
        "similarly named executable was incorrectly scanned: {report}"
    );
    assert!(
        !text.contains("negative-control.txt"),
        "a directory with an .exe suffix must not satisfy executable-stem matching: {report}"
    );
    assert_eq!(std::fs::read(&executable).unwrap(), b"orphan executable");
    assert_eq!(std::fs::read(&similar).unwrap(), b"must survive");
    assert_eq!(
        std::fs::read(directory_with_exe_suffix.join("negative-control.txt")).unwrap(),
        b"must survive"
    );
}

#[test]
fn cli_forced_clean_unregistered_exact_name_wrong_fingerprint_fails_before_mutation() {
    let temp = tempfile::tempdir().unwrap();
    let env = ForcedScanIsolatedEnv::new(temp.path());
    let name = "WCleaner Fingerprint Orphan Fixture";
    let search_root = temp.path().join("FingerprintOrphanSearchRoot");
    std::fs::create_dir_all(&search_root).unwrap();
    let orphan = search_root.join(name);
    std::fs::create_dir_all(&orphan).unwrap();
    std::fs::write(orphan.join("data.dat"), b"data").unwrap();
    let similar = search_root.join(format!("{name} Similar"));
    std::fs::create_dir_all(&similar).unwrap();
    std::fs::write(similar.join("negative-control.txt"), b"must survive").unwrap();
    let inventory = empty_inventory_fixture(&temp);
    let inventory_arg = inventory.display().to_string();
    let database = temp.path().join("forced-clean-history.sqlite");
    let database_arg = database.display().to_string();
    let search_root_arg = search_root.display().to_string();

    let scan = cli_json_forced_env(
        &env,
        &[
            "uninstall",
            "forced-scan",
            "--exact-name",
            name,
            "--inventory-fixture",
            &inventory_arg,
            "--search-location",
            &search_root_arg,
        ],
    );
    assert_eq!(
        scan["automatic_cleanup"]["candidate_count"].as_u64(),
        Some(1),
        "{scan}"
    );

    let wrong_fingerprint = "0".repeat(64);
    let clean = cli_output_forced_env(
        &env,
        &[
            "uninstall",
            "forced-clean",
            "--exact-name",
            name,
            "--inventory-fixture",
            &inventory_arg,
            "--database",
            &database_arg,
            "--search-location",
            &search_root_arg,
            "--approve",
            "--approve-automatic-cleanup",
            "--approval-fingerprint",
            &wrong_fingerprint,
        ],
    );
    assert_eq!(clean.status.code(), Some(3));
    let stderr: serde_json::Value = serde_json::from_slice(&clean.stderr).unwrap();
    assert!(
        stderr["error"]["message"]
            .as_str()
            .is_some_and(|message| message.contains("target set changed since review")),
        "wrong fingerprint did not fail closed before cleanup: {stderr}"
    );
    assert_eq!(std::fs::read(orphan.join("data.dat")).unwrap(), b"data");
    assert_eq!(
        std::fs::read(similar.join("negative-control.txt")).unwrap(),
        b"must survive"
    );
    assert!(
        !database.exists(),
        "wrong-fingerprint cleanup created a history database before approval validation"
    );
}

#[test]
fn cli_forced_scan_unregistered_exact_name_ambiguous_orphans_fail_closed() {
    let temp = tempfile::tempdir().unwrap();
    let env = ForcedScanIsolatedEnv::new(temp.path());
    let name = "WCleaner Ambiguous Orphan Fixture";
    let first_root = temp.path().join("AmbiguousOrphanSearchRootA");
    let second_root = temp.path().join("AmbiguousOrphanSearchRootB");
    for root in [&first_root, &second_root] {
        let candidate = root.join(name);
        std::fs::create_dir_all(&candidate).unwrap();
        std::fs::write(candidate.join("remnant.dat"), b"remnant").unwrap();
    }
    let inventory = empty_inventory_fixture(&temp);
    let inventory_arg = inventory.display().to_string();
    let first_root_arg = first_root.display().to_string();
    let second_root_arg = second_root.display().to_string();

    let output = cli_output_forced_env(
        &env,
        &[
            "uninstall",
            "forced-scan",
            "--exact-name",
            name,
            "--inventory-fixture",
            &inventory_arg,
            "--search-location",
            &first_root_arg,
            "--search-location",
            &second_root_arg,
        ],
    );

    assert_eq!(output.status.code(), Some(4));
    let stderr: serde_json::Value = serde_json::from_slice(&output.stderr).unwrap();
    let message = stderr["error"]["message"].as_str().unwrap_or_default();
    assert!(
        message.contains("ambiguous across 2 filesystem candidates"),
        "unexpected ambiguity error: {stderr}"
    );
    assert!(
        message.contains("--path"),
        "ambiguity error must direct the user to exact-path review: {stderr}"
    );
    assert!(
        first_root.join(name).join("remnant.dat").exists(),
        "failed read-only scan must not mutate the first ambiguous candidate"
    );
    assert!(
        second_root.join(name).join("remnant.dat").exists(),
        "failed read-only scan must not mutate the second ambiguous candidate"
    );
}

#[test]
fn cli_forced_scan_unregistered_exact_name_uses_custom_search_location_only_when_given() {
    let temp = tempfile::tempdir().unwrap();
    let env = ForcedScanIsolatedEnv::new(temp.path());
    let custom_root = temp.path().join("CustomApplications");
    let name = "WCleaner Custom Orphan Fixture";
    let orphan = custom_root.join(name);
    std::fs::create_dir_all(&orphan).unwrap();
    std::fs::write(orphan.join("remnant.dat"), b"remnant").unwrap();
    let inventory = empty_inventory_fixture(&temp);
    let inventory_arg = inventory.display().to_string();
    let custom_root_arg = custom_root.display().to_string();
    let orphan_path = orphan.display().to_string();
    let missing_location = temp.path().join("MissingSearchRoot");
    let missing_location_arg = missing_location.display().to_string();
    let file_location = temp.path().join("FileSearchRoot");
    std::fs::write(&file_location, b"not a directory").unwrap();
    let file_location_arg = file_location.display().to_string();

    let without_location = cli_output_forced_env(
        &env,
        &[
            "uninstall",
            "forced-scan",
            "--exact-name",
            name,
            "--inventory-fixture",
            &inventory_arg,
        ],
    );
    assert_eq!(without_location.status.code(), Some(4));

    let report = cli_json_forced_env(
        &env,
        &[
            "uninstall",
            "forced-scan",
            "--exact-name",
            name,
            "--inventory-fixture",
            &inventory_arg,
            "--search-location",
            &custom_root_arg,
            "--search-location",
            &missing_location_arg,
            "--search-location",
            &file_location_arg,
        ],
    );
    assert_eq!(
        report["target_kind"].as_str(),
        Some("unregistered-exact-name")
    );
    assert_eq!(report["account_scope"].as_str(), Some("CurrentUser"));
    assert_eq!(
        report["target"]["path"].as_str(),
        Some(orphan_path.as_str())
    );
    assert_eq!(
        report["automatic_cleanup"]["candidate_count"].as_u64(),
        Some(1),
        "{report}"
    );
    assert!(
        forced_report_text(&report).contains("wcleaner custom orphan fixture"),
        "custom bounded search root was not scanned: {report}"
    );
    let skipped = report["resolution"]["skipped_search_locations"]
        .as_array()
        .expect("skipped search locations must be an array")
        .iter()
        .filter_map(|entry| entry.as_str().map(str::to_lowercase))
        .collect::<Vec<_>>();
    assert!(
        skipped
            .iter()
            .any(|entry| entry.contains(&missing_location_arg.to_lowercase())),
        "missing custom search location was not reported: {report}"
    );
    assert!(
        skipped
            .iter()
            .any(|entry| entry.contains(&file_location_arg.to_lowercase())),
        "file custom search location was not reported: {report}"
    );
    assert_eq!(
        std::fs::read(orphan.join("remnant.dat")).unwrap(),
        b"remnant"
    );
}

#[test]
fn cli_forced_scan_exact_folder_and_executable_paths_are_contained_read_only() {
    let temp = tempfile::tempdir().unwrap();
    let env = ForcedScanIsolatedEnv::new(temp.path());

    let fixture_root = temp.path().join("ExactPathFixtures");
    std::fs::create_dir_all(&fixture_root).unwrap();
    let folder = fixture_root.join("WCleaner Folder Fixture");
    std::fs::create_dir_all(&folder).unwrap();
    std::fs::write(folder.join("payload.dat"), b"payload").unwrap();
    let folder_similar = fixture_root.join("WCleaner Folder Fixture Similar");
    std::fs::create_dir_all(&folder_similar).unwrap();
    std::fs::write(folder_similar.join("negative-control.txt"), b"must survive").unwrap();
    let folder_arg = folder.display().to_string();

    let folder_report =
        cli_json_forced_env(&env, &["uninstall", "forced-scan", "--path", &folder_arg]);
    assert_eq!(folder_report["target_kind"].as_str(), Some("exact-path"));
    assert_eq!(folder_report["account_scope"].as_str(), Some("CurrentUser"));
    assert_eq!(
        folder_report["target"]["input_kind"].as_str(),
        Some("folder")
    );
    assert_eq!(
        folder_report["target"]["executable_parent_inferred"].as_bool(),
        Some(false)
    );
    assert_eq!(
        folder_report["automatic_cleanup"]["candidate_count"].as_u64(),
        Some(1),
        "{folder_report}"
    );
    let folder_text = forced_report_text(&folder_report);
    assert!(folder_text.contains("wcleaner folder fixture"));
    assert!(!folder_text.contains("wcleaner folder fixture similar"));

    let exe_folder = fixture_root.join("WCleaner Exe Fixture");
    std::fs::create_dir_all(&exe_folder).unwrap();
    let executable = exe_folder.join("WCleaner Exe Fixture.exe");
    std::fs::write(&executable, b"exe").unwrap();
    std::fs::write(exe_folder.join("helper.dat"), b"helper").unwrap();
    let exe_similar = fixture_root.join("WCleaner Exe Fixture Similar");
    std::fs::create_dir_all(&exe_similar).unwrap();
    std::fs::write(exe_similar.join("negative-control.txt"), b"must survive").unwrap();
    let executable_arg = executable.display().to_string();
    let exe_folder_arg = exe_folder.display().to_string();

    let exe_report = cli_json_forced_env(
        &env,
        &["uninstall", "forced-scan", "--path", &executable_arg],
    );
    assert_eq!(
        exe_report["target"]["input_kind"].as_str(),
        Some("executable")
    );
    assert_eq!(
        exe_report["target"]["executable_parent_inferred"].as_bool(),
        Some(true)
    );
    assert_eq!(
        exe_report["target"]["scan_root"].as_str(),
        Some(exe_folder_arg.as_str())
    );
    assert_eq!(
        exe_report["automatic_cleanup"]["candidate_count"].as_u64(),
        Some(2),
        "the inferred executable parent must project to exact eligible leaves: {exe_report}"
    );
    let exe_target_text =
        serde_json::to_string(&exe_report["automatic_cleanup"]["targets"]).unwrap();
    assert!(exe_target_text.contains("helper.dat"), "{exe_report}");
    assert!(
        exe_target_text.contains("wcleaner exe fixture.exe"),
        "{exe_report}"
    );
    let exe_text = forced_report_text(&exe_report);
    assert!(exe_text.contains("helper.dat"));
    assert!(!exe_text.contains("wcleaner exe fixture similar"));
    assert_eq!(std::fs::read(&executable).unwrap(), b"exe");
    assert_eq!(
        std::fs::read(exe_similar.join("negative-control.txt")).unwrap(),
        b"must survive"
    );

    let system_root = std::env::var_os("SystemRoot")
        .map(PathBuf::from)
        .unwrap_or_else(|| PathBuf::from(r"C:\Windows"));
    let system_root_name = system_root
        .file_name()
        .expect("SystemRoot must have a final component")
        .to_os_string();
    let broad_alias = system_root.join("..").join(system_root_name);
    let broad_alias_arg = broad_alias.display().to_string();
    let broad = cli_output_forced_env(
        &env,
        &["uninstall", "forced-scan", "--path", &broad_alias_arg],
    );
    assert_eq!(broad.status.code(), Some(4));
    let stderr: serde_json::Value = serde_json::from_slice(&broad.stderr).unwrap();
    assert!(
        stderr["error"]["message"]
            .as_str()
            .is_some_and(|message| message.contains("too broad")),
        "dot-segment alias for a broad root was not rejected: {stderr}"
    );
}

#[test]
fn cli_forced_scan_unregistered_name_path_pair_requires_exact_correspondence() {
    let temp = tempfile::tempdir().unwrap();
    let env = ForcedScanIsolatedEnv::new(temp.path());
    let name = "WCleaner Paired Orphan Fixture";
    let fixture_root = temp.path().join("PairedOrphanFixtures");
    std::fs::create_dir_all(&fixture_root).unwrap();
    let orphan = fixture_root.join(name);
    std::fs::create_dir_all(&orphan).unwrap();
    std::fs::write(orphan.join("remnant.dat"), b"remnant").unwrap();
    let similar = fixture_root.join(format!("{name} Similar"));
    std::fs::create_dir_all(&similar).unwrap();
    std::fs::write(similar.join("negative-control.txt"), b"must survive").unwrap();
    let inventory = empty_inventory_fixture(&temp);
    let inventory_arg = inventory.display().to_string();
    let orphan_arg = orphan.display().to_string();
    let similar_arg = similar.display().to_string();

    let report = cli_json_forced_env(
        &env,
        &[
            "uninstall",
            "forced-scan",
            "--exact-name",
            name,
            "--path",
            &orphan_arg,
            "--inventory-fixture",
            &inventory_arg,
        ],
    );
    assert_eq!(report["target_kind"].as_str(), Some("exact-path"));
    assert_eq!(
        report["resolution"]["status"].as_str(),
        Some("resolved_unregistered_exact_path")
    );
    assert!(
        forced_report_text(&report).contains("wcleaner paired orphan fixture"),
        "paired exact path was not scanned: {report}"
    );

    let mismatched = cli_output_forced_env(
        &env,
        &[
            "uninstall",
            "forced-scan",
            "--exact-name",
            name,
            "--path",
            &similar_arg,
            "--inventory-fixture",
            &inventory_arg,
        ],
    );
    assert_eq!(mismatched.status.code(), Some(4));
    let stderr: serde_json::Value = serde_json::from_slice(&mismatched.stderr).unwrap();
    assert!(
        stderr["error"]["message"]
            .as_str()
            .is_some_and(|message| message.contains("does not correspond")),
        "unexpected mismatch error: {stderr}"
    );
    assert_eq!(
        std::fs::read(similar.join("negative-control.txt")).unwrap(),
        b"must survive"
    );
}

#[test]
fn cli_picker_launch_reports_missing_desktop_before_elevation_or_execution() {
    let temp = tempfile::tempdir().unwrap();
    let missing = temp.path().join("missing-wcleaner-desktop.exe");
    let output = cli_output(&["picker", "--desktop-path", &missing.display().to_string()]);
    assert!(!output.status.success());
    let stderr: serde_json::Value = serde_json::from_slice(&output.stderr).unwrap();
    assert_eq!(stderr["error"]["exit_code"].as_u64(), Some(5));
    assert!(
        stderr["error"]["message"]
            .as_str()
            .is_some_and(|message| message.contains("desktop executable is missing")),
        "unexpected picker launch error: {stderr}"
    );
    assert!(output.stdout.is_empty());
}

#[test]
fn cli_inventory_list_supports_revo_compatible_help_match_and_column_aliases() {
    let temp = tempfile::tempdir().unwrap();
    let setup = fixture_setup(&temp);
    let fixture = write_fixture(&temp, &setup.document);
    let fixture_arg = fixture.display().to_string();

    let default = cli_output(&["inventory", "list", "--inventory-fixture", &fixture_arg]);
    assert!(default.status.success());
    let default_stdout = String::from_utf8(default.stdout).unwrap();
    let default_machine = default_stdout
        .lines()
        .find(|line| line.split('\t').nth(1) == Some(setup.machine_name.as_str()))
        .expect("machine fixture row missing");
    assert_eq!(default_machine.split('\t').count(), 4);

    let columns = cli_output(&[
        "inventory",
        "list",
        "/i",
        "/u",
        "--inventory-fixture",
        &fixture_arg,
    ]);
    assert!(
        columns.status.success(),
        "column aliases failed: {}",
        String::from_utf8_lossy(&columns.stderr)
    );
    let columns_stdout = String::from_utf8(columns.stdout).unwrap();
    let machine = columns_stdout
        .lines()
        .find(|line| line.split('\t').nth(1) == Some(setup.machine_name.as_str()))
        .expect("machine fixture row missing with aliases");
    let fields: Vec<_> = machine.split('\t').collect();
    assert_eq!(fields.len(), 6, "unexpected alias row: {machine}");
    assert_eq!(fields[4], setup.machine_location);
    assert!(
        fields[5].contains("msiexec.exe /x"),
        "missing uninstall command: {machine}"
    );

    let broad = cli_output(&[
        "inventory",
        "list",
        "--match",
        "msiexec*",
        "--inventory-fixture",
        &fixture_arg,
    ]);
    assert!(broad.status.success());
    assert!(
        !String::from_utf8(broad.stdout).unwrap().trim().is_empty(),
        "broad --match should match uninstall-command metadata"
    );

    let name_only = cli_output(&[
        "inventory",
        "list",
        "/m",
        "msiexec*",
        "--inventory-fixture",
        &fixture_arg,
    ]);
    assert!(name_only.status.success());
    assert!(
        String::from_utf8(name_only.stdout)
            .unwrap()
            .trim()
            .is_empty(),
        "/m must be name-only rather than matching uninstall metadata"
    );

    let exact_name = cli_output(&[
        "inventory",
        "list",
        "/m",
        &setup.machine_name,
        "--inventory-fixture",
        &fixture_arg,
    ]);
    assert!(exact_name.status.success());
    let exact_stdout = String::from_utf8(exact_name.stdout).unwrap();
    let rows: Vec<_> = exact_stdout.lines().collect();
    assert_eq!(rows.len(), 1, "unexpected exact /m rows: {exact_stdout}");
    assert!(rows[0].split('\t').nth(1) == Some(setup.machine_name.as_str()));

    for alias in ["/help", "/?"] {
        let help = cli_output(&[alias]);
        assert!(
            help.status.success(),
            "{alias} failed: {}",
            String::from_utf8_lossy(&help.stderr)
        );
        let stdout = String::from_utf8(help.stdout).unwrap();
        assert!(
            stdout.contains("Usage:") && stdout.contains("wcleaner-cli"),
            "{alias} did not produce CLI help: {stdout}"
        );
    }
}

#[test]
fn cli_top_level_match_and_literal_slash_values_use_inventory_only() {
    let temp = tempfile::tempdir().unwrap();
    let setup = fixture_setup(&temp);
    let fixture = write_fixture(&temp, &setup.document);
    let fixture_arg = fixture.display().to_string();
    let output = cli_output(&[
        "/M",
        &setup.machine_name,
        "/i",
        "/U",
        "--inventory-fixture",
        &fixture_arg,
    ]);
    assert!(
        output.status.success(),
        "{}",
        String::from_utf8_lossy(&output.stderr)
    );
    let rows = String::from_utf8(output.stdout).unwrap();
    assert_eq!(rows.lines().count(), 1);
    assert_eq!(rows.split('\t').nth(1), Some(setup.machine_name.as_str()));
    assert!(rows.contains(&setup.machine_location));
    assert!(rows.contains("msiexec"));
    for literal in ["/i", "/u", "/p", "/m", "/?", "/help"] {
        let out = cli_output(&["/m", literal, "--inventory-fixture", &fixture_arg]);
        assert!(
            out.status.success(),
            "{literal} must remain a literal value"
        );
        assert!(out.stdout.is_empty());
    }
    assert!(!setup.maintenance_marker.exists());
}

#[test]
fn cli_installed_and_traced_workbooks_need_no_spreadsheet_executable_on_path() {
    let temp = tempfile::tempdir().unwrap();
    let setup = fixture_setup(&temp);
    let fixture = write_fixture(&temp, &setup.document);
    let fixture_arg = fixture.display().to_string();
    for (name, args, header) in [
        (
            "installed",
            vec![
                "inventory",
                "export",
                "--inventory-fixture",
                &fixture_arg,
                "--format",
                "xls",
                "--include-private-details",
            ],
            "Owner SID",
        ),
        (
            "traced",
            vec!["trace", "logs", "--export", "xls"],
            "Architecture",
        ),
    ] {
        let path = temp.path().join(format!("{name}.xls"));
        let output = cli_test_command()
            .args(args)
            .arg("--output")
            .arg(&path)
            .env("LOCALAPPDATA", temp.path())
            .env("PATH", "")
            .output()
            .unwrap();
        assert!(
            output.status.success(),
            "{name}: {}",
            String::from_utf8_lossy(&output.stderr)
        );
        let report = std::fs::read_to_string(path).unwrap();
        assert!(report.contains(header));
        assert!(report.ends_with("</Table></Worksheet></Workbook>"));
    }
    assert!(!setup.maintenance_marker.exists());
}

#[test]
fn cli_list_exports_never_truncate_existing_data() {
    let temp = tempfile::tempdir().unwrap();
    let setup = fixture_setup(&temp);
    let fixture = write_fixture(&temp, &setup.document);
    let before = std::fs::read(&fixture).unwrap();
    let existing = fixture.display().to_string();
    for args in [
        vec![
            "inventory",
            "export",
            "--inventory-fixture",
            &existing,
            "--output",
            &existing,
        ],
        vec!["trace", "logs", "--export", "html", "--output", &existing],
        vec!["/export", &existing, "/traced", "/xls"],
    ] {
        let result = cli_output_with_localappdata(&args, temp.path());
        assert!(
            !result.status.success(),
            "{args:?} replaced an existing file"
        );
        assert!(result.stdout.is_empty());
        assert!(String::from_utf8_lossy(&result.stderr).contains("failed to create new"));
        assert_eq!(std::fs::read(&fixture).unwrap(), before);
    }
    assert!(!setup.maintenance_marker.exists());
}

#[test]
fn cli_subcommand_slash_help_aliases_show_scoped_help() {
    for args in [
        vec!["inventory", "/?"],
        vec!["inventory", "/help"],
        vec!["inventory", "list", "/?"],
        vec!["inventory", "list", "/help"],
    ] {
        let output = cli_output(&args);
        assert!(
            output.status.success(),
            "{args:?} failed: {}",
            String::from_utf8_lossy(&output.stderr)
        );
        assert!(output.stderr.is_empty(), "{args:?} wrote stderr");
        let stdout = String::from_utf8(output.stdout).unwrap();
        assert!(
            stdout.contains("Usage:"),
            "{args:?} did not produce scoped help: {stdout}"
        );
    }
}

#[test]
fn cli_inventory_match_name_value_that_looks_like_slash_help_is_not_rewritten() {
    let temp = tempfile::tempdir().unwrap();
    let setup = fixture_setup(&temp);
    let fixture = write_fixture(&temp, &setup.document);
    let fixture_arg = fixture.display().to_string();

    let output = cli_output(&[
        "inventory",
        "list",
        "/m",
        "/?",
        "--inventory-fixture",
        &fixture_arg,
    ]);
    assert!(
        output.status.success(),
        "slash-like match value failed: {}",
        String::from_utf8_lossy(&output.stderr)
    );
    let stdout = String::from_utf8(output.stdout).unwrap();
    assert!(
        !stdout.contains("Usage:"),
        "match value was rewritten into help: {stdout}"
    );
    assert!(
        stdout.trim().is_empty(),
        "slash-like match unexpectedly matched rows: {stdout}"
    );
}

#[test]
fn cli_syntax_errors_are_machine_readable_json() {
    let output = cli_output(&["inventory", "list", "--definitely-invalid"]);
    assert_eq!(output.status.code(), Some(2));
    assert!(output.stdout.is_empty());
    let stderr: serde_json::Value = serde_json::from_slice(&output.stderr).unwrap();
    assert_eq!(stderr["error"]["class"].as_str(), Some("syntax_error"));
    assert_eq!(stderr["error"]["exit_code"].as_u64(), Some(2));
    assert_eq!(stderr["error"]["kind"].as_str(), Some("UnknownArgument"));
    assert!(
        stderr["error"]["message"]
            .as_str()
            .is_some_and(|message| message.contains("--definitely-invalid")),
        "unexpected syntax error: {stderr}"
    );
}

#[test]
fn cli_inventory_list_revo_pager_alias_pages_without_hanging_noninteractive_stdin() {
    let temp = tempfile::tempdir().unwrap();
    let setup = fixture_setup(&temp);
    let fixture = write_fixture(&temp, &setup.document);
    let fixture_arg = fixture.display().to_string();

    let output = cli_output(&[
        "inventory",
        "list",
        "/p",
        "--page-size",
        "2",
        "--inventory-fixture",
        &fixture_arg,
    ]);
    assert!(
        output.status.success(),
        "pager alias failed: {}",
        String::from_utf8_lossy(&output.stderr)
    );
    let stdout = String::from_utf8(output.stdout).unwrap();
    let prompts = stdout.matches("-- Press Enter for next page --").count();
    let row_count = stdout
        .lines()
        .filter(|line| !line.starts_with("-- Press Enter"))
        .count();
    assert_eq!(row_count, 7, "unexpected paged rows: {stdout}");
    assert_eq!(prompts, 3, "expected three page prompts: {stdout}");
}

#[test]
fn cli_inventory_list_revo_pager_waits_for_input_between_pages() {
    use std::io::{BufRead, BufReader, Write};

    let temp = tempfile::tempdir().unwrap();
    let setup = fixture_setup(&temp);
    let fixture = write_fixture(&temp, &setup.document);
    let fixture_arg = fixture.display().to_string();

    let mut child = cli_test_command()
        .args([
            "inventory",
            "list",
            "/p",
            "--page-size",
            "2",
            "--inventory-fixture",
            &fixture_arg,
        ])
        .stdin(std::process::Stdio::piped())
        .stdout(std::process::Stdio::piped())
        .spawn()
        .unwrap();
    let mut stdin = child.stdin.take().unwrap();
    let mut stdout = BufReader::new(child.stdout.take().unwrap());
    let mut line = String::new();

    for expected_prompts in 1..=3 {
        for _ in 0..2 {
            line.clear();
            assert!(stdout.read_line(&mut line).unwrap() > 0, "missing page row");
            assert!(
                !line.starts_with("-- Press Enter"),
                "premature prompt: {line}"
            );
        }
        line.clear();
        assert!(stdout.read_line(&mut line).unwrap() > 0, "missing prompt");
        assert!(
            line.starts_with("-- Press Enter for next page --"),
            "expected prompt {expected_prompts}, got {line}"
        );
        assert!(
            child.try_wait().unwrap().is_none(),
            "pager exited before input at prompt {expected_prompts}"
        );
        stdin.write_all(b"\n").unwrap();
        stdin.flush().unwrap();
    }

    line.clear();
    assert!(
        stdout.read_line(&mut line).unwrap() > 0,
        "missing final row"
    );
    assert!(
        !line.starts_with("-- Press Enter"),
        "unexpected final prompt"
    );
    let status = child.wait().unwrap();
    assert!(status.success(), "pager failed: {status}");
}

#[test]
fn cli_revo_export_compatibility_translates_installed_and_traced_exports() {
    let temp = tempfile::tempdir().unwrap();
    let setup = fixture_setup(&temp);
    let fixture = write_fixture(&temp, &setup.document);

    for (list_flag, format_flag, extension, required_header) in [
        ("/all", "/txt", "txt", "Stable ID"),
        ("/traced", "/html", "html", "Log ID"),
    ] {
        let output_path = temp.path().join(format!(
            "revo-export-{}.{extension}",
            list_flag.trim_start_matches('/')
        ));
        let output_arg = output_path.display().to_string();
        let output = cli_output_with_isolated_inventory(
            &["/export", &output_arg, list_flag, format_flag],
            temp.path(),
            &fixture,
        );
        assert!(
            output.status.success(),
            "/export {list_flag} {format_flag} failed: stdout={} stderr={}",
            String::from_utf8_lossy(&output.stdout),
            String::from_utf8_lossy(&output.stderr)
        );
        let report: serde_json::Value = serde_json::from_slice(&output.stdout).unwrap();
        if list_flag == "/all" {
            assert_eq!(report["entries"].as_u64(), Some(7));
        } else {
            assert_eq!(report["row_count"].as_u64(), Some(0));
        }
        let exported = std::fs::read_to_string(&output_path).unwrap();
        assert!(
            exported.contains(required_header),
            "export missing {required_header}: {exported}"
        );
        if list_flag == "/all" {
            assert!(exported.contains(&setup.machine_name));
        }
    }

    for invalid in [
        vec!["/export", "out.txt", "/txt"],
        vec!["/export", "out.txt", "/all", "/traced", "/txt"],
        vec!["/export", "out.txt", "/all", "/txt", "/html"],
    ] {
        let output = cli_output_with_isolated_inventory(&invalid, temp.path(), &fixture);
        assert!(
            !output.status.success(),
            "invalid compatibility shape unexpectedly succeeded: {invalid:?}"
        );
    }
}

#[derive(Clone, Copy)]
struct CatalogMatchFixtureOptions {
    revoked: bool,
    multiple_versions: bool,
    expires_epoch_seconds: u64,
}

impl Default for CatalogMatchFixtureOptions {
    fn default() -> Self {
        Self {
            revoked: false,
            multiple_versions: false,
            expires_epoch_seconds: 4_000_000_000,
        }
    }
}

fn install_catalog_match_fixture(localappdata: &Path) {
    install_catalog_match_fixture_with_options(localappdata, CatalogMatchFixtureOptions::default());
}

fn install_catalog_match_fixture_with_options(
    localappdata: &Path,
    options: CatalogMatchFixtureOptions,
) {
    use std::collections::{BTreeMap, BTreeSet};
    use wcleaner_catalog::{
        CATALOG_SCHEMA_VERSION, CatalogBundle, CatalogCache, CatalogIndexPayload, CatalogRecord,
        TRUSTED_KEY_STORE_SCHEMA_VERSION, TrustedKeyPin, TrustedKeyStore, TrustedKeys,
        generate_signing_seed, sign_index_payload, signing_key_from_seed_hex, trusted_key_from_hex,
    };
    use wcleaner_tracing::{
        NormalizedOperation, NormalizedTarget, NormalizedTrace, NormalizedTraceRecord,
        ReplayDisposition, ReplaySummary, ScopedPath, TRACE_SCHEMA_VERSION, TraceArchitecture,
        TraceBeforeState, TraceOs, TracePathScope,
    };

    let cache_dir = localappdata.join("WCleaner").join("CatalogCache");
    std::fs::create_dir_all(&cache_dir).unwrap();
    let normalized_trace = NormalizedTrace {
        schema_version: TRACE_SCHEMA_VERSION,
        trace_id: "trace-contoso-widget-1-0".into(),
        architecture: TraceArchitecture::X64,
        os: TraceOs {
            product: "Windows".into(),
            version: "10.0".into(),
            build: 20348,
        },
        records: vec![NormalizedTraceRecord {
            sequence: 1,
            operation: NormalizedOperation::Create,
            target: NormalizedTarget::File {
                path: ScopedPath {
                    scope: TracePathScope::ProgramFiles,
                    placeholder: "<PROGRAMFILES>".into(),
                    relative_path: "BenchmarkFixture/app.exe".into(),
                },
                is_dir: false,
            },
            before_state: Some(TraceBeforeState::Absent),
            ownership_confidence: wcleaner_core::Confidence::High,
            shared_resource: false,
            metadata: BTreeMap::new(),
            disposition: ReplayDisposition::Automatic,
            review_reasons: Vec::new(),
        }],
        replay: ReplaySummary {
            automatic: 1,
            requires_review: 0,
            blocked: 0,
            can_auto_apply: true,
        },
    };
    let mut records = vec![CatalogRecord {
        record_id: "contoso-widget-1-0-0-en-us-x64".into(),
        product_id: "contoso-widget".into(),
        display_name: "Contoso Widget".into(),
        version: "1.0".into(),
        locale: "en-US".into(),
        architecture: TraceArchitecture::X64,
        normalized_trace: normalized_trace.clone(),
        provenance: None,
    }];
    if options.multiple_versions {
        let mut second_trace = normalized_trace;
        second_trace.trace_id = "trace-contoso-widget-2-0".into();
        records.push(CatalogRecord {
            record_id: "contoso-widget-2-0-0-en-us-x64".into(),
            product_id: "contoso-widget".into(),
            display_name: "Contoso Widget".into(),
            version: "2.0".into(),
            locale: "en-US".into(),
            architecture: TraceArchitecture::X64,
            normalized_trace: second_trace,
            provenance: None,
        });
    }
    let bundle = CatalogBundle {
        schema_version: CATALOG_SCHEMA_VERSION,
        bundle_id: "planner-match-fixture-v1".into(),
        created_epoch_seconds: 100,
        records,
    };
    let cache = CatalogCache::new(&cache_dir);
    let descriptor = cache.install_bundle(&bundle).unwrap();
    let seed = generate_signing_seed().unwrap();
    let seed_hex = seed
        .iter()
        .map(|byte| format!("{byte:02x}"))
        .collect::<String>();
    let signing_key = signing_key_from_seed_hex(&seed_hex).unwrap();
    let verifying_key_hex = signing_key
        .verifying_key_bytes()
        .iter()
        .map(|byte| format!("{byte:02x}"))
        .collect::<String>();
    let trusted_key =
        trusted_key_from_hex("planner-match-fixture", &verifying_key_hex, 0, None).unwrap();
    let keys = TrustedKeys::try_new(vec![trusted_key]).unwrap();
    let index = sign_index_payload(
        CatalogIndexPayload {
            schema_version: CATALOG_SCHEMA_VERSION,
            index_version: 1,
            generated_epoch_seconds: 100,
            expires_epoch_seconds: options.expires_epoch_seconds,
            minimum_reader_schema_version: CATALOG_SCHEMA_VERSION,
            bundles: vec![descriptor],
            revoked_record_ids: if options.revoked {
                BTreeSet::from(["contoso-widget-1-0-0-en-us-x64".to_string()])
            } else {
                BTreeSet::new()
            },
        },
        "planner-match-fixture",
        &signing_key,
    )
    .unwrap();
    cache.install_signed_index(&index, &keys, 101).unwrap();
    let trust_path = localappdata
        .join("WCleaner")
        .join("catalog-trusted-keys.json");
    std::fs::write(
        &trust_path,
        serde_json::to_vec_pretty(&TrustedKeyStore {
            schema_version: TRUSTED_KEY_STORE_SCHEMA_VERSION,
            keys: vec![TrustedKeyPin {
                key_id: "planner-match-fixture".into(),
                verifying_key_hex,
                valid_from_epoch_seconds: 0,
                valid_until_epoch_seconds: None,
            }],
        })
        .unwrap(),
    )
    .unwrap();
}

#[test]
fn cli_forced_scan_catalog_match_is_advisory_bounded_and_conservative() {
    let temp = tempfile::tempdir().unwrap();
    let app = temp.path().join("ContosoWidget");
    std::fs::create_dir_all(&app).unwrap();
    std::fs::write(app.join("orphan.dat"), "payload").unwrap();
    let localappdata = temp.path().join("catalog-localappdata");
    std::fs::create_dir_all(&localappdata).unwrap();
    install_catalog_match_fixture(&localappdata);

    let mut record = forced_scan_record("Contoso Widget", "ContosoWidget", RegistryView::X64, &app);
    if let DesktopInstallSourceRecord::UninstallRegistry { version, .. } = &mut record {
        *version = Some("1.0".into());
    }
    let fixture = write_fixture(&temp, &DesktopInstallDiscoveryFixture::new(vec![record]));
    let scan = cli_json_with_localappdata(
        &[
            "uninstall",
            "forced-scan",
            "--exact-name",
            "Contoso Widget",
            "--inventory-fixture",
            &fixture.display().to_string(),
        ],
        &localappdata,
    );

    assert_eq!(scan["catalog_match"]["available"].as_bool(), Some(true));
    assert_eq!(
        scan["catalog_match"]["execution_authorized"].as_bool(),
        Some(false)
    );
    assert_eq!(
        scan["catalog_match"]["report"]["outcome"].as_str(),
        Some("ambiguous"),
        "missing locale/architecture evidence must not become silent exact replay authority: {scan}"
    );
    assert_eq!(
        scan["catalog_match"]["report"]["recommendation"].as_str(),
        Some("ReviewCatalogCandidates")
    );
    let candidates = scan["catalog_match"]["report"]["candidates"]
        .as_array()
        .unwrap();
    assert_eq!(candidates.len(), 1);
    assert_eq!(
        candidates[0]["record_id"].as_str(),
        Some("contoso-widget-1-0-0-en-us-x64")
    );
    assert!(
        candidates[0]["missing_dimensions"]
            .as_array()
            .is_some_and(|dimensions| dimensions
                .iter()
                .any(|dimension| dimension.as_str() == Some("Locale"))
                && dimensions
                    .iter()
                    .any(|dimension| dimension.as_str() == Some("Architecture"))),
        "missing dimensions were not explicit: {scan}"
    );
    assert!(
        !scan["catalog_match"]
            .to_string()
            .contains("trace-contoso-widget"),
        "advisory planner evidence embedded the trace payload instead of a bounded summary"
    );
}

#[test]
fn cli_catalog_search_reports_bounded_candidates_and_dimension_explanations() {
    let temp = tempfile::tempdir().unwrap();
    let localappdata = temp.path().join("catalog-search-localappdata");
    std::fs::create_dir_all(&localappdata).unwrap();
    install_catalog_match_fixture(&localappdata);

    let exact = cli_json_with_localappdata(
        &[
            "catalog",
            "search",
            "--name",
            "Contoso Widget",
            "--version",
            "1.0",
            "--locale",
            "en-US",
            "--architecture",
            "x64",
            "--product-id",
            "contoso-widget",
        ],
        &localappdata,
    );
    assert_eq!(exact["outcome"].as_str(), Some("exact"));
    assert_eq!(
        exact["execution_authorized"].as_bool(),
        Some(false),
        "catalog search must remain advisory rather than replay authority: {exact}"
    );
    let candidates = exact["candidates"].as_array().unwrap();
    assert_eq!(candidates.len(), 1);
    assert_eq!(
        candidates[0]["record_id"].as_str(),
        Some("contoso-widget-1-0-0-en-us-x64")
    );
    assert!(
        !exact.to_string().contains("trace-contoso-widget"),
        "catalog search embedded the normalized trace payload instead of a bounded summary"
    );

    let mismatched = cli_json_with_localappdata(
        &[
            "catalog",
            "search",
            "--name",
            "Contoso Widget",
            "--version",
            "2.0",
            "--locale",
            "en-US",
            "--architecture",
            "x64",
            "--product-id",
            "contoso-widget",
        ],
        &localappdata,
    );
    assert_eq!(mismatched["outcome"].as_str(), Some("mismatched"));
    assert_eq!(
        mismatched["recommendation"].as_str(),
        Some("ReviewMismatchedRecords")
    );
    let candidates = mismatched["candidates"].as_array().unwrap();
    assert_eq!(candidates.len(), 1);
    assert!(
        candidates[0]["mismatches"]
            .as_array()
            .is_some_and(|mismatches| mismatches.iter().any(|mismatch| {
                mismatch["Version"]["installed"].as_str() == Some("2.0")
                    && mismatch["Version"]["catalog"].as_str() == Some("1.0")
            })),
        "version mismatch was not explained with both values: {mismatched}"
    );
}

#[test]
fn cli_catalog_search_reports_ambiguous_version_choices() {
    let temp = tempfile::tempdir().unwrap();
    let localappdata = temp.path().join("catalog-ambiguous-localappdata");
    std::fs::create_dir_all(&localappdata).unwrap();
    install_catalog_match_fixture_with_options(
        &localappdata,
        CatalogMatchFixtureOptions {
            multiple_versions: true,
            ..CatalogMatchFixtureOptions::default()
        },
    );

    let ambiguous = cli_json_with_localappdata(
        &["catalog", "search", "--name", "Contoso Widget"],
        &localappdata,
    );
    assert_eq!(ambiguous["outcome"].as_str(), Some("ambiguous"));
    assert_eq!(
        ambiguous["recommendation"].as_str(),
        Some("ReviewCatalogCandidates")
    );
    assert_eq!(
        ambiguous["execution_authorized"].as_bool(),
        Some(false),
        "ambiguous catalog evidence must not become replay authority: {ambiguous}"
    );
    let candidates = ambiguous["candidates"].as_array().unwrap();
    assert_eq!(candidates.len(), 2, "{ambiguous}");
    let record_ids = candidates
        .iter()
        .filter_map(|candidate| candidate["record_id"].as_str())
        .collect::<std::collections::BTreeSet<_>>();
    assert_eq!(
        record_ids,
        std::collections::BTreeSet::from([
            "contoso-widget-1-0-0-en-us-x64",
            "contoso-widget-2-0-0-en-us-x64",
        ])
    );
    assert!(
        candidates.iter().all(
            |candidate| candidate["missing_dimensions"]
                .as_array()
                .is_some_and(|dimensions| dimensions
                    .iter()
                    .any(|dimension| dimension.as_str() == Some("Version")))
        ),
        "each ambiguous candidate must keep the missing version dimension explicit: {ambiguous}"
    );
}

#[test]
fn cli_catalog_search_reports_no_match_fallback() {
    let temp = tempfile::tempdir().unwrap();
    let localappdata = temp.path().join("catalog-nomatch-localappdata");
    std::fs::create_dir_all(&localappdata).unwrap();
    install_catalog_match_fixture(&localappdata);

    let missing = cli_json_with_localappdata(
        &[
            "catalog",
            "search",
            "--name",
            "Definitely Missing Product",
            "--version",
            "9.9",
        ],
        &localappdata,
    );
    assert_eq!(missing["outcome"].as_str(), Some("no-match"));
    assert_eq!(
        missing["recommendation"].as_str(),
        Some("FallbackToLocalTraceOrForcedReview")
    );
    assert_eq!(missing["execution_authorized"].as_bool(), Some(false));
    assert!(
        missing["explanations"]
            .to_string()
            .contains("local tracing or forced-removal review"),
        "no-match fallback was not explained: {missing}"
    );
}

#[test]
fn cli_catalog_search_marks_stale_offline_cache_for_review() {
    let temp = tempfile::tempdir().unwrap();
    let localappdata = temp.path().join("catalog-stale-localappdata");
    std::fs::create_dir_all(&localappdata).unwrap();
    install_catalog_match_fixture_with_options(
        &localappdata,
        CatalogMatchFixtureOptions {
            expires_epoch_seconds: 200,
            ..CatalogMatchFixtureOptions::default()
        },
    );

    let stale = cli_json_with_localappdata(
        &[
            "catalog",
            "search",
            "--name",
            "Contoso Widget",
            "--version",
            "1.0",
            "--locale",
            "en-US",
            "--architecture",
            "x64",
            "--product-id",
            "contoso-widget",
        ],
        &localappdata,
    );
    assert_eq!(stale["outcome"].as_str(), Some("exact"));
    assert_eq!(stale["freshness"].as_str(), Some("Stale"));
    assert_eq!(
        stale["recommendation"].as_str(),
        Some("ReviewCatalogCandidates"),
        "a stale offline cache must downgrade even exact use to review: {stale}"
    );
    assert_eq!(stale["execution_authorized"].as_bool(), Some(false));
    assert!(
        stale["explanations"]
            .to_string()
            .contains("catalog cache is stale"),
        "stale offline cache was not explained: {stale}"
    );
}

#[test]
fn cli_catalog_search_refuses_revoked_record_replay() {
    let temp = tempfile::tempdir().unwrap();
    let localappdata = temp.path().join("catalog-revoked-localappdata");
    std::fs::create_dir_all(&localappdata).unwrap();
    install_catalog_match_fixture_with_options(
        &localappdata,
        CatalogMatchFixtureOptions {
            revoked: true,
            ..CatalogMatchFixtureOptions::default()
        },
    );

    let revoked = cli_json_with_localappdata(
        &[
            "catalog",
            "search",
            "--name",
            "Contoso Widget",
            "--version",
            "1.0",
            "--locale",
            "en-US",
            "--architecture",
            "x64",
            "--product-id",
            "contoso-widget",
        ],
        &localappdata,
    );
    assert_eq!(revoked["outcome"].as_str(), Some("revoked"));
    assert_eq!(
        revoked["recommendation"].as_str(),
        Some("DoNotReplayRevokedRecord")
    );
    assert_eq!(revoked["execution_authorized"].as_bool(), Some(false));
    let candidates = revoked["candidates"].as_array().unwrap();
    assert_eq!(candidates.len(), 1, "{revoked}");
    assert_eq!(
        candidates[0]["record_id"].as_str(),
        Some("contoso-widget-1-0-0-en-us-x64")
    );
    assert!(
        revoked["explanations"].to_string().contains("revoked"),
        "revoked record behavior was not explained: {revoked}"
    );
}

#[test]
fn cli_catalog_search_includes_local_trace_log_suggestions() {
    let temp = tempfile::tempdir().unwrap();
    let localappdata = temp.path().join("catalog-local-suggestions");
    std::fs::create_dir_all(&localappdata).unwrap();
    install_catalog_match_fixture(&localappdata);
    install_contoso_local_trace_log(&localappdata, "1.0");

    let result = cli_json_with_localappdata(
        &[
            "catalog",
            "search",
            "--name",
            "Contoso Widget",
            "--version",
            "1.0",
            "--locale",
            "en-US",
            "--architecture",
            "x64",
            "--product-id",
            "contoso-widget",
        ],
        &localappdata,
    );

    assert_eq!(result["outcome"].as_str(), Some("exact"));
    let local = &result["local_trace_logs"];
    assert_eq!(local["available"].as_bool(), Some(true));
    assert_eq!(local["read_only"].as_bool(), Some(true));
    assert_eq!(local["execution_authorized"].as_bool(), Some(false));
    assert_eq!(local["match_count"].as_u64(), Some(1));
    assert_eq!(local["exact_identity_count"].as_u64(), Some(1));
    assert_eq!(local["mismatch_count"].as_u64(), Some(0));
    let candidates = local["candidates"].as_array().unwrap();
    assert_eq!(candidates.len(), 1, "{result}");
    assert_eq!(
        candidates[0]["summary"]["log_id"].as_str(),
        Some("contoso-widget-1-0")
    );
    assert_eq!(
        candidates[0]["summary"]["architecture"].as_str(),
        Some("X64")
    );
    assert!(
        candidates[0]["missing_dimensions"]
            .as_array()
            .is_some_and(|dimensions| dimensions
                .iter()
                .any(|dimension| dimension.as_str() == Some("Locale"))),
        "local logs must keep locale unverified rather than inventing it: {result}"
    );
    assert!(
        !result.to_string().contains("local-trace-contoso-widget")
            && !result.to_string().contains("trace-contoso-widget"),
        "local/remote log suggestions embedded normalized trace payloads: {result}"
    );
}

#[test]
fn cli_forced_scan_unregistered_exact_name_suggests_local_and_catalog_logs() {
    let temp = tempfile::tempdir().unwrap();
    let env = ForcedScanIsolatedEnv::new(temp.path());
    install_catalog_match_fixture(&env.local_app_data);
    install_contoso_local_trace_log(&env.local_app_data, "1.0");
    let fixture = empty_inventory_fixture(&temp);
    let fixture_arg = fixture.display().to_string();
    let search_root = temp.path().join("forced-catalog-search-root");
    let orphan = search_root.join("Contoso Widget");
    std::fs::create_dir_all(&orphan).unwrap();
    std::fs::write(orphan.join("orphan.dat"), "synthetic orphan").unwrap();
    let search_root_arg = search_root.display().to_string();

    let scan = cli_json_forced_env(
        &env,
        &[
            "uninstall",
            "forced-scan",
            "--exact-name",
            "Contoso Widget",
            "--search-location",
            &search_root_arg,
            "--inventory-fixture",
            &fixture_arg,
        ],
    );

    assert_eq!(scan["scan_only"].as_bool(), Some(true));
    assert_eq!(
        scan["target_kind"].as_str(),
        Some("unregistered-exact-name")
    );
    assert_eq!(
        scan["log_suggestions"]["identity_source"].as_str(),
        Some("exact-unregistered-name")
    );
    assert_eq!(
        scan["log_suggestions"]["execution_authorized"].as_bool(),
        Some(false)
    );
    assert_eq!(
        scan["catalog_match"]["available"].as_bool(),
        Some(true),
        "unregistered exact-name forced scans must consult the offline catalog: {scan}"
    );
    assert_eq!(
        scan["catalog_match"]["report"]["outcome"].as_str(),
        Some("ambiguous"),
        "missing version/locale/architecture evidence must stay review-only: {scan}"
    );
    let local = &scan["log_suggestions"]["local_trace_logs"];
    assert_eq!(local["available"].as_bool(), Some(true));
    assert_eq!(local["match_count"].as_u64(), Some(1));
    assert_eq!(
        local["candidates"][0]["summary"]["log_id"].as_str(),
        Some("contoso-widget-1-0")
    );
    assert!(
        scan["trace_log_lookup"].is_null(),
        "automatic suggestions must not require the legacy manual lookup query: {scan}"
    );
    assert!(
        !scan.to_string().contains("local-trace-contoso-widget")
            && !scan.to_string().contains("trace-contoso-widget"),
        "forced-removal log suggestions embedded normalized trace payloads: {scan}"
    );
}

#[test]
fn cli_uninstall_plan_suggests_local_and_catalog_logs_before_review() {
    let temp = tempfile::tempdir().unwrap();
    let env = ForcedScanIsolatedEnv::new(temp.path());
    install_catalog_match_fixture(&env.local_app_data);
    install_contoso_local_trace_log(&env.local_app_data, "2.0");
    let app = temp.path().join("ContosoWidget");
    std::fs::create_dir_all(&app).unwrap();
    std::fs::write(app.join("app.exe"), "synthetic application").unwrap();
    let uninstaller = app.join("uninstall.exe");
    std::fs::write(&uninstaller, "synthetic uninstaller").unwrap();

    let mut record = forced_scan_record(
        "Contoso Widget",
        "ContosoWidgetPlan",
        RegistryView::X64,
        &app,
    );
    if let DesktopInstallSourceRecord::UninstallRegistry {
        uninstall_command,
        version,
        ..
    } = &mut record
    {
        *version = Some("1.0".into());
        *uninstall_command = Some(format!("\"{}\" /S", uninstaller.display()));
    }
    let fixture = write_fixture(&temp, &DesktopInstallDiscoveryFixture::new(vec![record]));
    let fixture_arg = fixture.display().to_string();
    let inventory = cli_json_forced_env(
        &env,
        &[
            "inventory",
            "list",
            "--format",
            "json",
            "--inventory-fixture",
            &fixture_arg,
        ],
    );
    let stable_id = inventory.as_array().unwrap()[0]["stable_id"]
        .as_str()
        .unwrap()
        .to_string();

    let plan = cli_json_forced_env(
        &env,
        &[
            "uninstall",
            "plan",
            "--stable-id",
            &stable_id,
            "--inventory-fixture",
            &fixture_arg,
        ],
    );

    assert_eq!(plan["execution_enabled"].as_bool(), Some(false));
    assert_eq!(
        plan["log_suggestions"]["identity_source"].as_str(),
        Some("registered-inventory")
    );
    assert_eq!(
        plan["log_suggestions"]["execution_authorized"].as_bool(),
        Some(false)
    );
    assert_eq!(
        plan["catalog_match"]["report"]["outcome"].as_str(),
        Some("ambiguous"),
        "registry inventory must not fabricate locale/architecture evidence: {plan}"
    );
    let local = &plan["log_suggestions"]["local_trace_logs"];
    assert_eq!(local["available"].as_bool(), Some(true));
    assert_eq!(local["match_count"].as_u64(), Some(1));
    assert_eq!(local["mismatch_count"].as_u64(), Some(1));
    assert_eq!(
        local["candidates"][0]["summary"]["log_id"].as_str(),
        Some("contoso-widget-2-0")
    );
    assert!(
        local["candidates"][0]["mismatches"]
            .as_array()
            .is_some_and(|mismatches| mismatches.iter().any(|mismatch| {
                mismatch["Version"]["installed"].as_str() == Some("1.0")
                    && mismatch["Version"]["log"].as_str() == Some("2.0")
            })),
        "normal-removal review did not explain both sides of the local version mismatch: {plan}"
    );
    assert!(
        local["candidates"][0]["missing_dimensions"]
            .as_array()
            .is_some_and(|dimensions| dimensions
                .iter()
                .any(|dimension| dimension.as_str() == Some("Architecture"))
                && dimensions
                    .iter()
                    .any(|dimension| dimension.as_str() == Some("Locale"))),
        "local review must expose missing architecture/locale evidence: {plan}"
    );
    assert!(
        !plan.to_string().contains("local-trace-contoso-widget")
            && !plan.to_string().contains("trace-contoso-widget"),
        "normal-removal log suggestions embedded normalized trace payloads: {plan}"
    );
}

#[test]
fn cli_trace_plan_uninstall_explains_catalog_dimension_mismatches_before_review() {
    let temp = tempfile::tempdir().unwrap();
    let localappdata = temp.path().join("trace-catalog-localappdata");
    std::fs::create_dir_all(&localappdata).unwrap();
    install_catalog_match_fixture(&localappdata);
    let library_root = temp.path().join("trace-library");
    let library = wcleaner_trace_library::TraceLibrary::new(&library_root);
    let mut incompatible_log = contoso_trace_log("2.0");
    incompatible_log.normalized_trace.architecture = wcleaner_tracing::TraceArchitecture::X86;
    library.install_log(&incompatible_log).unwrap();
    let library_arg = library_root.display().to_string();
    let log_id = contoso_widget_log_id("2.0");

    let plan = cli_json_with_localappdata(
        &[
            "trace",
            "plan-uninstall",
            "--log-id",
            &log_id,
            "--library",
            &library_arg,
        ],
        &localappdata,
    );

    assert_eq!(plan["read_only"].as_bool(), Some(true));
    assert_eq!(
        plan["catalog_match"]["available"].as_bool(),
        Some(true),
        "traced-uninstall review must consult offline catalog evidence without failing the plan: {plan}"
    );
    assert_eq!(
        plan["catalog_match"]["report"]["outcome"].as_str(),
        Some("mismatched")
    );
    assert_eq!(
        plan["catalog_match"]["report"]["recommendation"].as_str(),
        Some("ReviewMismatchedRecords")
    );
    assert_eq!(
        plan["catalog_match"]["execution_authorized"].as_bool(),
        Some(false)
    );
    let candidates = plan["catalog_match"]["report"]["candidates"]
        .as_array()
        .unwrap();
    assert_eq!(candidates.len(), 1, "{plan}");
    assert!(
        candidates[0]["mismatches"]
            .as_array()
            .is_some_and(|mismatches| mismatches.iter().any(|mismatch| {
                mismatch["Version"]["installed"].as_str() == Some("2.0")
                    && mismatch["Version"]["catalog"].as_str() == Some("1.0")
            })),
        "trace review did not explain both sides of the version mismatch: {plan}"
    );
    assert!(
        candidates[0]["mismatches"]
            .as_array()
            .is_some_and(|mismatches| mismatches.iter().any(|mismatch| {
                mismatch["Architecture"]["installed"].as_str() == Some("X86")
                    && mismatch["Architecture"]["catalog"].as_str() == Some("X64")
            })),
        "trace review did not explain both sides of the architecture mismatch: {plan}"
    );
    assert!(
        candidates[0]["missing_dimensions"]
            .as_array()
            .is_some_and(|dimensions| dimensions
                .iter()
                .any(|dimension| dimension.as_str() == Some("Locale"))),
        "local trace logs do not carry locale evidence, so review must keep it explicit: {plan}"
    );
    assert!(
        !plan["catalog_match"]
            .to_string()
            .contains("trace-contoso-widget"),
        "catalog evidence embedded the normalized trace payload: {plan}"
    );
}

#[test]
fn cli_forced_scan_path_only_does_not_infer_log_identity_from_path() {
    let temp = tempfile::tempdir().unwrap();
    let env = ForcedScanIsolatedEnv::new(temp.path());
    install_catalog_match_fixture(&env.local_app_data);
    install_contoso_local_trace_log(&env.local_app_data, "1.0");
    let fixture = empty_inventory_fixture(&temp);
    let fixture_arg = fixture.display().to_string();
    let remnant = temp.path().join("Contoso Widget");
    std::fs::create_dir_all(&remnant).unwrap();
    std::fs::write(remnant.join("leftover.dat"), "synthetic remnant").unwrap();
    let remnant_arg = remnant.display().to_string();

    let scan = cli_json_forced_env(
        &env,
        &[
            "uninstall",
            "forced-scan",
            "--path",
            &remnant_arg,
            "--inventory-fixture",
            &fixture_arg,
        ],
    );

    assert_eq!(scan["scan_only"].as_bool(), Some(true));
    assert_eq!(scan["target_kind"].as_str(), Some("exact-path"));
    assert!(
        scan["catalog_match"].is_null(),
        "path-only forced scans must not fabricate catalog identity: {scan}"
    );
    let suggestions = &scan["log_suggestions"];
    assert_eq!(
        suggestions["identity_source"].as_str(),
        Some("path-only-no-display-name")
    );
    assert!(suggestions["query"].is_null(), "{scan}");
    assert_eq!(
        suggestions["local_trace_logs"]["available"].as_bool(),
        Some(false)
    );
    assert_eq!(
        suggestions["catalog_match"]["available"].as_bool(),
        Some(false)
    );
    assert!(
        suggestions["review_note"]
            .as_str()
            .is_some_and(|note| note.contains("does not prove product identity")),
        "path-only identity boundary was not explained: {scan}"
    );
}
