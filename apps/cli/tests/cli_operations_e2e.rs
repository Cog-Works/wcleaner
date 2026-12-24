#![cfg(windows)]

use std::path::{Path, PathBuf};
use std::process::{Command, Output};
use wcleaner_core::RegistryView;
use wcleaner_windows::{DesktopInstallDiscoveryFixture, DesktopInstallSourceRecord};

struct IsolatedEnv {
    vars: Vec<(&'static str, String)>,
    user_profile: PathBuf,
    local_app_data: PathBuf,
    roaming_app_data: PathBuf,
    backup_vault: PathBuf,
}

fn non_verbatim_path(path: PathBuf) -> PathBuf {
    let text = path.to_string_lossy();
    let bs = char::from(92);
    let unc_prefix = format!("{bs}{bs}?{bs}UNC{bs}");
    let verbatim_prefix = format!("{bs}{bs}?{bs}");
    if let Some(rest) = text.strip_prefix(&unc_prefix) {
        return PathBuf::from(format!("{bs}{bs}{rest}"));
    }
    if let Some(rest) = text.strip_prefix(&verbatim_prefix) {
        return PathBuf::from(rest);
    }
    path
}

fn canonical_fixture_path(path: &Path) -> PathBuf {
    std::fs::create_dir_all(path).unwrap();
    non_verbatim_path(std::fs::canonicalize(path).unwrap())
}

fn isolated_env(temp: &tempfile::TempDir) -> IsolatedEnv {
    let root = temp.path().join("isolated-environment");
    let user_profile = canonical_fixture_path(&root.join("UserProfile"));
    let roaming_app_data = canonical_fixture_path(&user_profile.join(r"AppData\Roaming"));
    let local_app_data = canonical_fixture_path(&user_profile.join(r"AppData\Local"));
    let program_data = canonical_fixture_path(&root.join("ProgramData"));
    let program_files = canonical_fixture_path(&root.join("ProgramFiles"));
    let program_files_x86 = canonical_fixture_path(&root.join("ProgramFiles(x86)"));
    let public = canonical_fixture_path(&root.join("Public"));
    let temp_root = canonical_fixture_path(&root.join("Temp"));
    let vault = temp.path().join("operation-backup-vault");
    IsolatedEnv {
        vars: vec![
            ("USERPROFILE", user_profile.display().to_string()),
            ("APPDATA", roaming_app_data.display().to_string()),
            ("LOCALAPPDATA", local_app_data.display().to_string()),
            ("PROGRAMDATA", program_data.display().to_string()),
            ("ProgramFiles", program_files.display().to_string()),
            ("ProgramFiles(x86)", program_files_x86.display().to_string()),
            ("PUBLIC", public.display().to_string()),
            ("TEMP", temp_root.display().to_string()),
            ("TMP", temp_root.display().to_string()),
            ("WCLEANER_BACKUP_VAULT", vault.display().to_string()),
        ],
        user_profile,
        local_app_data,
        roaming_app_data,
        backup_vault: vault,
    }
}

fn env_with_cancelled_launch_override(env: &IsolatedEnv) -> Vec<(&'static str, String)> {
    let mut vars = env.vars.clone();
    vars.push((
        wcleaner_windows::TEST_ELEVATED_LAUNCH_ENV,
        "cancelled".into(),
    ));
    vars
}

fn cli_output_for_program(program: &Path, args: &[String], envs: &[(&str, String)]) -> Output {
    let mut command = Command::new(program);
    command.args(args);
    for (name, value) in envs {
        command.env(name, value);
    }
    command.output().unwrap()
}

fn cli_program() -> PathBuf {
    PathBuf::from(env!("CARGO_BIN_EXE_wcleaner-cli"))
}

fn cli_output(args: &[String], envs: &[(&str, String)]) -> Output {
    cli_output_for_program(&cli_program(), args, envs)
}

fn cli_json(args: &[String], envs: &[(&str, String)]) -> serde_json::Value {
    let output = cli_output(args, envs);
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

fn cli_error_json(args: &[String], envs: &[(&str, String)]) -> (i32, serde_json::Value, String) {
    let output = cli_output(args, envs);
    assert!(
        !output.status.success(),
        "CLI unexpectedly succeeded: stdout={}",
        String::from_utf8_lossy(&output.stdout)
    );
    let stdout = String::from_utf8_lossy(&output.stdout).into_owned();
    (
        output.status.code().unwrap_or(-1),
        serde_json::from_slice(&output.stderr).unwrap_or_else(|error| {
            panic!(
                "CLI stderr was not JSON: {error}; stderr={}",
                String::from_utf8_lossy(&output.stderr)
            )
        }),
        stdout,
    )
}

fn completed_item_payloads(database: &Path, operation_id: &str) -> Vec<serde_json::Value> {
    let store = wcleaner_storage::ReadOnlyStore::open_existing(database).unwrap();
    let record = store
        .operation_history_record(operation_id)
        .unwrap()
        .unwrap_or_else(|| panic!("operation {operation_id} missing from history"));
    assert_eq!(
        record.state, "completed",
        "operation did not finish cleanly"
    );
    record
        .items
        .iter()
        .filter(|item| item.state == "completed")
        .map(|item| {
            serde_json::from_str(&item.payload_json)
                .unwrap_or_else(|error| panic!("completed item payload was not JSON: {error}"))
        })
        .collect()
}

fn uninstall_key(child: &str) -> String {
    format!(r"HKCU\Software\Microsoft\Windows\CurrentVersion\Uninstall\{child}")
}

fn forced_scan_record(
    display_name: &str,
    child: &str,
    view: RegistryView,
    install_location: &Path,
) -> DesktopInstallSourceRecord {
    DesktopInstallSourceRecord::UninstallRegistry {
        registry_key: uninstall_key(child),
        registry_view: view,
        display_name: display_name.into(),
        version: Some("1.0.0".into()),
        publisher: Some(format!("WCleaner Fixture Publisher for {display_name}")),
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

fn write_inventory_fixture(
    temp: &tempfile::TempDir,
    records: Vec<DesktopInstallSourceRecord>,
) -> PathBuf {
    let path = temp.path().join("desktop-install-discovery.json");
    let document = DesktopInstallDiscoveryFixture::new(records);
    std::fs::write(&path, serde_json::to_vec_pretty(&document).unwrap()).unwrap();
    path
}

fn sha256_hex(bytes: &[u8]) -> String {
    use sha2::Digest;
    sha2::Sha256::digest(bytes)
        .iter()
        .map(|byte| format!("{byte:02x}"))
        .collect()
}

fn trace_file_record(
    sequence: u64,
    relative_path: &str,
    post_capture_sha256: &str,
) -> wcleaner_tracing::NormalizedTraceRecord {
    wcleaner_tracing::NormalizedTraceRecord {
        sequence,
        operation: wcleaner_tracing::NormalizedOperation::Create,
        target: wcleaner_tracing::NormalizedTarget::File {
            path: wcleaner_tracing::ScopedPath {
                scope: wcleaner_tracing::TracePathScope::UserLocalAppData,
                placeholder: "<LOCALAPPDATA>".into(),
                relative_path: relative_path.into(),
            },
            is_dir: false,
        },
        before_state: Some(wcleaner_tracing::TraceBeforeState::Absent),
        ownership_confidence: wcleaner_core::Confidence::High,
        shared_resource: false,
        metadata: std::collections::BTreeMap::from([(
            "post_capture_file_sha256".to_string(),
            post_capture_sha256.to_string(),
        )]),
        disposition: wcleaner_tracing::ReplayDisposition::Automatic,
        review_reasons: Vec::new(),
    }
}

fn trace_log_with_records(
    display_name: &str,
    log_id: &str,
    trace_id: &str,
    records: Vec<wcleaner_tracing::NormalizedTraceRecord>,
) -> wcleaner_trace_library::TraceLog {
    let automatic = records
        .iter()
        .filter(|record| record.disposition == wcleaner_tracing::ReplayDisposition::Automatic)
        .count();
    let requires_review = records
        .iter()
        .filter(|record| record.disposition == wcleaner_tracing::ReplayDisposition::RequiresReview)
        .count();
    let blocked = records
        .iter()
        .filter(|record| record.disposition == wcleaner_tracing::ReplayDisposition::Blocked)
        .count();
    wcleaner_trace_library::TraceLog {
        schema_version: wcleaner_trace_library::TRACE_LOG_SCHEMA_VERSION,
        log_id: log_id.into(),
        display_name: display_name.into(),
        product_id: Some(format!("{log_id}-product")),
        version: Some("1.0.0".into()),
        created_epoch_seconds: 100,
        icon: None,
        normalized_trace: wcleaner_tracing::NormalizedTrace {
            schema_version: wcleaner_tracing::TRACE_SCHEMA_VERSION,
            trace_id: trace_id.into(),
            architecture: wcleaner_tracing::TraceArchitecture::X64,
            os: wcleaner_tracing::TraceOs {
                product: "Windows".into(),
                version: "10.0".into(),
                build: 20348,
            },
            records,
            replay: wcleaner_tracing::ReplaySummary {
                automatic,
                requires_review,
                blocked,
                can_auto_apply: requires_review == 0 && blocked == 0,
            },
        },
    }
}

fn review_file_record(
    sequence: u64,
    relative_path: &str,
    post_capture_sha256: &str,
    confidence: wcleaner_core::Confidence,
    shared_resource: bool,
    review_reason: wcleaner_tracing::ReviewReason,
) -> wcleaner_tracing::NormalizedTraceRecord {
    let mut record = trace_file_record(sequence, relative_path, post_capture_sha256);
    record.ownership_confidence = confidence;
    record.shared_resource = shared_resource;
    record.disposition = wcleaner_tracing::ReplayDisposition::RequiresReview;
    record.review_reasons = vec![review_reason];
    record
}

fn trace_registry_key_record(
    sequence: u64,
    key_path: &str,
) -> wcleaner_tracing::NormalizedTraceRecord {
    wcleaner_tracing::NormalizedTraceRecord {
        sequence,
        operation: wcleaner_tracing::NormalizedOperation::Create,
        target: wcleaner_tracing::NormalizedTarget::RegistryKey {
            key_path: key_path.into(),
            view: RegistryView::X64,
        },
        before_state: Some(wcleaner_tracing::TraceBeforeState::Absent),
        ownership_confidence: wcleaner_core::Confidence::High,
        shared_resource: false,
        metadata: Default::default(),
        disposition: wcleaner_tracing::ReplayDisposition::Automatic,
        review_reasons: Vec::new(),
    }
}

fn trace_registry_value_record(
    sequence: u64,
    key_path: &str,
    value_name: &str,
) -> wcleaner_tracing::NormalizedTraceRecord {
    wcleaner_tracing::NormalizedTraceRecord {
        sequence,
        operation: wcleaner_tracing::NormalizedOperation::Create,
        target: wcleaner_tracing::NormalizedTarget::RegistryValue {
            key_path: key_path.into(),
            value_name: value_name.into(),
            view: RegistryView::X64,
        },
        before_state: Some(wcleaner_tracing::TraceBeforeState::Absent),
        ownership_confidence: wcleaner_core::Confidence::High,
        shared_resource: false,
        metadata: Default::default(),
        disposition: wcleaner_tracing::ReplayDisposition::Automatic,
        review_reasons: Vec::new(),
    }
}

struct TraceRegistryFixture {
    root: String,
}

impl TraceRegistryFixture {
    fn new(test_name: &str) -> Self {
        let nanos = std::time::SystemTime::now()
            .duration_since(std::time::UNIX_EPOCH)
            .unwrap()
            .as_nanos();
        Self {
            root: format!(
                r"HKCU\Software\WCleaner\Fixtures\wc53-{test_name}-{}-{nanos}",
                std::process::id()
            ),
        }
    }
}

impl Drop for TraceRegistryFixture {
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

fn write_fixture_registry_string(key_path: &str, value_name: &str, data: &str) {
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

fn fixture_registry_value_exists(key_path: &str, value_name: &str) -> bool {
    wcleaner_windows::registry_value_exists(&RegistryView::X64, key_path, value_name).unwrap()
}

fn read_fixture_registry_string(key_path: &str, value_name: &str) -> String {
    let relative = fixture_hkcu_relative(key_path);
    let mut options = windows_registry::CURRENT_USER.options();
    options.read().wow64_64();
    let key = options
        .open(&relative)
        .unwrap_or_else(|error| panic!("failed to open fixture key {key_path}: {error}"));
    let value = key.get_value(value_name).unwrap_or_else(|error| {
        panic!("failed to read fixture value {key_path}::{value_name}: {error}")
    });
    String::try_from(value).unwrap_or_else(|error| {
        panic!("fixture value {key_path}::{value_name} was not a string: {error}")
    })
}

fn fixture_registry_key_exists(key_path: &str) -> bool {
    wcleaner_windows::registry_key_exists(&RegistryView::X64, key_path).unwrap()
}

struct LockedFixtureFile {
    handle: windows_sys::Win32::Foundation::HANDLE,
}

impl Drop for LockedFixtureFile {
    fn drop(&mut self) {
        // SAFETY: `handle` was successfully returned by CreateFileW in
        // lock_fixture_file and is closed exactly once here.
        unsafe {
            windows_sys::Win32::Foundation::CloseHandle(self.handle);
        }
    }
}

fn lock_fixture_file(path: &Path) -> LockedFixtureFile {
    use windows_sys::Win32::Foundation::INVALID_HANDLE_VALUE;
    use windows_sys::Win32::Storage::FileSystem::{
        CreateFileW, FILE_ATTRIBUTE_NORMAL, FILE_GENERIC_READ, FILE_GENERIC_WRITE, FILE_SHARE_READ,
        OPEN_EXISTING,
    };
    let wide = path
        .to_string_lossy()
        .encode_utf16()
        .chain(std::iter::once(0))
        .collect::<Vec<_>>();
    // SAFETY: `wide` is a null-terminated UTF-16 buffer that outlives the
    // call. Optional pointer parameters are null and no template handle is
    // used. The returned handle is checked before being owned by LockedFixtureFile.
    let handle = unsafe {
        CreateFileW(
            wide.as_ptr(),
            FILE_GENERIC_READ | FILE_GENERIC_WRITE,
            FILE_SHARE_READ,
            std::ptr::null(),
            OPEN_EXISTING,
            FILE_ATTRIBUTE_NORMAL,
            std::ptr::null_mut(),
        )
    };
    assert_ne!(handle, INVALID_HANDLE_VALUE);
    LockedFixtureFile { handle }
}

fn sequences(value: &serde_json::Value, key: &str) -> Vec<u64> {
    value[key]
        .as_array()
        .unwrap_or_else(|| panic!("missing array {key}: {value}"))
        .iter()
        .filter_map(|entry| entry["sequence"].as_u64())
        .collect()
}

fn write_firefox_profile(roaming_app_data: &Path, profile_id: &str, extensions: &[(&str, &str)]) {
    let root = roaming_app_data
        .join("Mozilla")
        .join("Firefox")
        .join("Profiles")
        .join(profile_id);
    std::fs::create_dir_all(&root).unwrap();
    let addons = extensions
        .iter()
        .map(|(id, name)| {
            serde_json::json!({
                "id": id,
                "type": "extension",
                "active": true,
                "location": "app-profile",
                "version": "1.0",
                "path": format!("extensions/{id}.xpi"),
                "defaultLocale": {"name": name}
            })
        })
        .collect::<Vec<_>>();
    std::fs::write(
        root.join("extensions.json"),
        serde_json::json!({"addons": addons}).to_string(),
    )
    .unwrap();
    let extensions_dir = root.join("extensions");
    std::fs::create_dir_all(&extensions_dir).unwrap();
    for (id, _) in extensions {
        std::fs::write(
            extensions_dir.join(format!("{id}.xpi")),
            format!("fixture payload for {id}"),
        )
        .unwrap();
    }
}

fn secure_delete_args(path: &Path, database: &Path, scan_only: bool) -> Vec<String> {
    let mut args = vec![
        "secure-delete".into(),
        "--path".into(),
        path.display().to_string(),
        "--database".into(),
        database.display().to_string(),
    ];
    if scan_only {
        args.push("--scan-only".into());
    }
    args
}

#[test]
fn revo_regular_uninstall_scan_and_reviewed_cleanup_execute_only_fixtures() {
    let temp = tempfile::tempdir().unwrap();
    let env = isolated_env(&temp);
    let cli = cli_program();
    let display_name = "WCleaner WC57 Broken App 5A56F62E";
    let app = temp.path().join("BrokenAppFixture5A56F62E");
    std::fs::create_dir_all(&app).unwrap();
    std::fs::write(app.join("payload.dat"), b"fixture payload").unwrap();
    let profile_leftover = env.local_app_data.join(display_name);
    std::fs::create_dir_all(&profile_leftover).unwrap();
    std::fs::write(profile_leftover.join("settings.dat"), b"fixture settings").unwrap();
    let unrelated_profile = env
        .local_app_data
        .join("WCleaner WC57 Broken App 5A56F62E Backup");
    std::fs::create_dir_all(&unrelated_profile).unwrap();
    std::fs::write(
        unrelated_profile.join("negative-control.txt"),
        b"must survive",
    )
    .unwrap();
    let user_document = env.user_profile.join(r"Documents\important.txt");
    std::fs::create_dir_all(user_document.parent().unwrap()).unwrap();
    std::fs::write(&user_document, b"user data must survive").unwrap();
    let fixture = write_inventory_fixture(
        &temp,
        vec![forced_scan_record(
            display_name,
            "BrokenAppFixture5A56F62E",
            RegistryView::X64,
            &app,
        )],
    );
    let fixture_before = std::fs::read(&fixture).unwrap();

    let scan_args = vec![
        "/mu".into(),
        display_name.into(),
        "/path".into(),
        app.display().to_string(),
        "/mode".into(),
        "moderate".into(),
        "/64".into(),
        "--inventory-fixture".into(),
        fixture.display().to_string(),
    ];
    let scan = {
        let output = cli_output_for_program(&cli, &scan_args, &env.vars);
        assert!(
            output.status.success(),
            "forced scan failed: status={:?}\nstdout={}\nstderr={}",
            output.status,
            String::from_utf8_lossy(&output.stdout),
            String::from_utf8_lossy(&output.stderr)
        );
        serde_json::from_slice::<serde_json::Value>(&output.stdout).unwrap()
    };
    assert_eq!(scan["scan_only"].as_bool(), Some(true));
    assert_eq!(scan["mutation_enabled"].as_bool(), Some(false));
    assert_eq!(scan["target_kind"].as_str(), Some("registered-install"));
    assert_eq!(
        scan["automatic_cleanup"]["candidate_count"].as_u64(),
        Some(2),
        "install root and exact profile leftover were not both reviewed: {scan}"
    );
    let fingerprint = scan["automatic_cleanup"]["approval_fingerprint"]
        .as_str()
        .expect("scan must emit the review fingerprint")
        .to_string();
    assert_eq!(fingerprint.len(), 64);
    assert_eq!(std::fs::read(&fixture).unwrap(), fixture_before);
    assert!(app.join("payload.dat").is_file());
    assert!(profile_leftover.join("settings.dat").is_file());

    let database = temp.path().join("forced-clean-history.db");
    let execute_args = vec![
        "/mu".into(),
        display_name.into(),
        "/path".into(),
        app.display().to_string(),
        "/mode".into(),
        "moderate".into(),
        "/64".into(),
        "--execute".into(),
        "--inventory-fixture".into(),
        fixture.display().to_string(),
        "--database".into(),
        database.display().to_string(),
        "--approve".into(),
        "--approve-automatic-cleanup".into(),
        "--approval-fingerprint".into(),
        fingerprint,
    ];
    let output = cli_output_for_program(&cli, &execute_args, &env.vars);
    assert!(
        output.status.success(),
        "reviewed forced cleanup failed: status={:?}\nstdout={}\nstderr={}",
        output.status,
        String::from_utf8_lossy(&output.stdout),
        String::from_utf8_lossy(&output.stderr)
    );
    let execution: serde_json::Value = serde_json::from_slice(&output.stdout).unwrap();
    assert_eq!(execution["cleanup"]["failed_items"].as_u64(), Some(0));
    assert_eq!(
        execution["cleanup"]["completed_items"].as_u64(),
        Some(2),
        "both reviewed cleanup roots did not complete: {execution}"
    );
    assert!(
        !app.join("payload.dat").exists(),
        "reviewed install-root file survived cleanup"
    );
    assert!(
        !profile_leftover.join("settings.dat").exists(),
        "reviewed exact profile leftover file survived cleanup"
    );
    // Recursive parent targets are intentionally not selected (R0): removal is
    // limited to reviewed exact leaves, so an emptied parent may remain. If it
    // does, it must not retain any unreviewed content.
    for directory in [&app, &profile_leftover] {
        if directory.exists() {
            assert!(
                std::fs::read_dir(directory).unwrap().next().is_none(),
                "reviewed leftover directory retained unreviewed content: {}",
                directory.display()
            );
        }
    }
    assert_eq!(
        std::fs::read(unrelated_profile.join("negative-control.txt")).unwrap(),
        b"must survive"
    );
    assert_eq!(
        std::fs::read(&user_document).unwrap(),
        b"user data must survive"
    );
    assert!(
        database.is_file(),
        "approved cleanup did not journal machine-readable history"
    );
    let operation_id = execution["cleanup"]["operation_id"]
        .as_str()
        .expect("cleanup output must expose its operation id");
    let payloads = completed_item_payloads(&database, operation_id);
    assert_eq!(payloads.len(), 2, "journal lost a completed cleanup item");
    assert!(
        payloads
            .iter()
            .all(|payload| payload["result"]["file_backup"]["backup_id"]
                .as_str()
                .is_some()),
        "cleanup history lacks verified file-backup evidence: {payloads:?}"
    );
}

#[test]
fn trace_replay_executes_unchanged_files_and_preserves_user_modified_files() {
    let temp = tempfile::tempdir().unwrap();
    let env = isolated_env(&temp);
    let cli = cli_program();
    let trace_root = env.local_app_data.join("WCleaner Trace Fixture");
    std::fs::create_dir_all(&trace_root).unwrap();
    let unchanged = trace_root.join("app.exe");
    let changed = trace_root.join("user-edited.txt");
    let unrelated = trace_root.join("unrelated-control.txt");
    std::fs::write(&unchanged, b"traced executable bytes").unwrap();
    std::fs::write(&changed, b"capture-time bytes").unwrap();
    let unchanged_hash = sha256_hex(b"traced executable bytes");
    let changed_original_hash = sha256_hex(b"capture-time bytes");
    std::fs::write(&changed, b"user edited after capture").unwrap();
    std::fs::write(&unrelated, b"unrelated user file must survive").unwrap();

    let log = trace_log_with_records(
        "WCleaner Trace Fixture",
        "wcleaner-trace-fixture-1",
        "trace-wcleaner-trace-fixture-1",
        vec![
            trace_file_record(1, "WCleaner Trace Fixture/app.exe", &unchanged_hash),
            trace_file_record(
                2,
                "WCleaner Trace Fixture/user-edited.txt",
                &changed_original_hash,
            ),
        ],
    );
    let library_root = temp.path().join("trace-library");
    let library = wcleaner_trace_library::TraceLibrary::new(&library_root);
    library.install_log(&log).unwrap();
    let library_arg = library_root.display().to_string();

    let plan_args = vec![
        "trace".into(),
        "plan-uninstall".into(),
        "--log-name".into(),
        "WCleaner Trace Fixture".into(),
        "--library".into(),
        library_arg.clone(),
    ];
    let plan = {
        let output = cli_output_for_program(&cli, &plan_args, &env.vars);
        assert!(
            output.status.success(),
            "trace plan failed: status={:?}\nstdout={}\nstderr={}",
            output.status,
            String::from_utf8_lossy(&output.stdout),
            String::from_utf8_lossy(&output.stderr)
        );
        serde_json::from_slice::<serde_json::Value>(&output.stdout).unwrap()
    };
    assert_eq!(plan["read_only"].as_bool(), Some(true));
    assert_eq!(plan["automatic_deletion_target_count"].as_u64(), Some(2));

    let database = temp.path().join("trace-history.db");
    let execute_args = vec![
        "/tu".into(),
        "WCleaner Trace Fixture".into(),
        "--library".into(),
        library_arg,
        "--database".into(),
        database.display().to_string(),
        "--approve".into(),
        "--mode".into(),
        "complete".into(),
    ];
    let output = cli_output_for_program(&cli, &execute_args, &env.vars);
    assert!(
        output.status.success(),
        "trace replay failed: status={:?}\nstdout={}\nstderr={}",
        output.status,
        String::from_utf8_lossy(&output.stdout),
        String::from_utf8_lossy(&output.stderr)
    );
    let execution: serde_json::Value = serde_json::from_slice(&output.stdout).unwrap();
    assert_eq!(execution["execution"]["failed_items"].as_u64(), Some(0));
    assert_eq!(execution["execution"]["completed_items"].as_u64(), Some(1));
    let reconciled = execution["reconciled_into_review"]
        .as_array()
        .expect("changed file must be reconciled into review");
    assert_eq!(reconciled.len(), 1, "{execution}");
    assert_eq!(
        reconciled[0]["reason"].as_str(),
        Some("content_changed_since_capture")
    );
    assert!(
        !unchanged.exists(),
        "unchanged trace fixture file was not deleted"
    );
    assert_eq!(
        std::fs::read(&changed).unwrap(),
        b"user edited after capture",
        "user-modified traced file was deleted"
    );
    assert_eq!(
        std::fs::read(&unrelated).unwrap(),
        b"unrelated user file must survive"
    );
    assert!(
        database.is_file(),
        "approved trace replay did not journal machine-readable history"
    );
    let operation_id = execution["execution"]["operation_id"]
        .as_str()
        .expect("trace output must expose its operation id");
    let payloads = completed_item_payloads(&database, operation_id);
    assert_eq!(payloads.len(), 1, "journal lost the completed trace item");
    assert!(
        payloads[0]["result"]["file_backup"]["backup_id"]
            .as_str()
            .is_some(),
        "trace history lacks verified file-backup evidence: {payloads:?}"
    );
}

#[test]
fn trace_modes_compare_on_same_fixture_and_preserve_user_edits_and_shared_records() {
    let temp = tempfile::tempdir().unwrap();
    let env = isolated_env(&temp);
    let trace_root = env.local_app_data.join("WCleaner Trace Mode Fixture");
    let automatic = trace_root.join("automatic.txt");
    let review = trace_root.join("review.txt");
    let shared = trace_root.join("shared.txt");
    let user_edited = trace_root.join("user-edited.txt");
    let unrelated = trace_root.join("unrelated-control.txt");
    let automatic_hash = sha256_hex(b"automatic traced bytes");
    let review_hash = sha256_hex(b"review traced bytes");
    let shared_hash = sha256_hex(b"shared traced bytes");
    let user_original_hash = sha256_hex(b"capture-time user file bytes");

    let log = trace_log_with_records(
        "WCleaner Trace Mode Fixture",
        "wcleaner-trace-mode-fixture",
        "trace-wcleaner-trace-mode-fixture",
        vec![
            trace_file_record(
                1,
                "WCleaner Trace Mode Fixture/automatic.txt",
                &automatic_hash,
            ),
            review_file_record(
                2,
                "WCleaner Trace Mode Fixture/review.txt",
                &review_hash,
                wcleaner_core::Confidence::Low,
                false,
                wcleaner_tracing::ReviewReason::LowOwnershipConfidence,
            ),
            review_file_record(
                3,
                "WCleaner Trace Mode Fixture/shared.txt",
                &shared_hash,
                wcleaner_core::Confidence::High,
                true,
                wcleaner_tracing::ReviewReason::SharedModification,
            ),
            trace_file_record(
                4,
                "WCleaner Trace Mode Fixture/user-edited.txt",
                &user_original_hash,
            ),
        ],
    );
    let library_root = temp.path().join("trace-library");
    let library = wcleaner_trace_library::TraceLibrary::new(&library_root);
    library.install_log(&log).unwrap();
    let library_arg = library_root.display().to_string();

    let plan_args = |mode: &str, select: Option<u64>| -> Vec<String> {
        let mut args = vec![
            "trace".into(),
            "plan-uninstall".into(),
            "--log-name".into(),
            "WCleaner Trace Mode Fixture".into(),
            "--library".into(),
            library_arg.clone(),
            "--mode".into(),
            mode.into(),
        ];
        if let Some(sequence) = select {
            args.push("--select".into());
            args.push(sequence.to_string());
        }
        args
    };
    let complete_plan = cli_json(&plan_args("complete", None), &env.vars);
    assert_eq!(complete_plan["mode"].as_str(), Some("complete"));
    assert_eq!(
        sequences(&complete_plan, "automatic_records"),
        vec![1, 4],
        "complete mode must plan only automatic creates: {complete_plan}"
    );
    let complete_review = sequences(&complete_plan, "review_records");
    assert!(complete_review.contains(&2), "{complete_plan}");
    assert!(complete_review.contains(&3), "{complete_plan}");
    let shared_entry = complete_plan["review_records"]
        .as_array()
        .unwrap()
        .iter()
        .find(|entry| entry["sequence"].as_u64() == Some(3))
        .expect("shared record must be visible in the read-only review plan");
    assert_eq!(
        shared_entry["target"]["relative_path"].as_str(),
        Some("WCleaner Trace Mode Fixture/shared.txt")
    );
    assert_eq!(shared_entry["target"]["kind"].as_str(), Some("file"));
    assert_eq!(shared_entry["custom_selectable"].as_bool(), Some(true));

    let custom_preview = cli_json(&plan_args("custom", None), &env.vars);
    assert_eq!(
        custom_preview["automatic_deletion_target_count"].as_u64(),
        Some(0),
        "custom mode without exact sequences must not imply broad deletion consent: {custom_preview}"
    );
    assert_eq!(
        sequences(&custom_preview, "review_records"),
        vec![1, 2, 3, 4],
        "custom review must expose every selectable record identity: {custom_preview}"
    );
    let custom_shared_plan = cli_json(&plan_args("custom", Some(3)), &env.vars);
    assert_eq!(
        sequences(&custom_shared_plan, "automatic_records"),
        vec![3],
        "exact custom selection did not select only the shared record: {custom_shared_plan}"
    );

    let seed_fixture = || {
        std::fs::create_dir_all(&trace_root).unwrap();
        std::fs::write(&automatic, b"automatic traced bytes").unwrap();
        std::fs::write(&review, b"review traced bytes").unwrap();
        std::fs::write(&shared, b"shared traced bytes").unwrap();
        std::fs::write(&user_edited, b"user edited after capture").unwrap();
        std::fs::write(&unrelated, b"unrelated user file must survive").unwrap();
    };

    seed_fixture();
    let missing_selection_args = vec![
        "trace".into(),
        "execute-uninstall".into(),
        "--log-name".into(),
        "WCleaner Trace Mode Fixture".into(),
        "--library".into(),
        library_arg.clone(),
        "--database".into(),
        temp.path()
            .join("trace-mode-custom-missing.db")
            .display()
            .to_string(),
        "--approve".into(),
        "--mode".into(),
        "custom".into(),
    ];
    let (code, error, stdout) = cli_error_json(&missing_selection_args, &env.vars);
    assert_eq!(code, 4, "{error}");
    assert_eq!(error["error"]["class"].as_str(), Some("target_invalid"));
    assert!(
        stdout.trim().is_empty(),
        "missing custom selection emitted partial execution output: {stdout}"
    );
    assert!(
        automatic.exists() && review.exists() && shared.exists() && user_edited.exists(),
        "missing custom selection mutated fixture files"
    );

    for (mode, select, automatic_survives, review_survives, shared_survives, expected_completed) in [
        ("complete", None, false, true, true, 1u64),
        ("advanced", None, false, false, true, 2u64),
        ("custom", Some(3u64), true, true, false, 1u64),
    ] {
        seed_fixture();
        let database = temp.path().join(format!("trace-mode-{mode}.db"));
        let mut args = vec![
            "trace".into(),
            "execute-uninstall".into(),
            "--log-name".into(),
            "WCleaner Trace Mode Fixture".into(),
            "--library".into(),
            library_arg.clone(),
            "--database".into(),
            database.display().to_string(),
            "--approve".into(),
            "--mode".into(),
            mode.into(),
        ];
        if let Some(sequence) = select {
            args.push("--select".into());
            args.push(sequence.to_string());
        }
        let execution = cli_json(&args, &env.vars);
        assert_eq!(
            execution["execution"]["completed_items"].as_u64(),
            Some(expected_completed),
            "{mode} completed the wrong traced item count: {execution}"
        );
        assert_eq!(execution["execution"]["failed_items"].as_u64(), Some(0));
        let items = execution["items"]
            .as_array()
            .expect("traced execution must expose item outcomes");
        assert_eq!(items.len(), expected_completed as usize, "{execution}");
        assert!(
            items
                .iter()
                .all(|item| item["state"].as_str() == Some("completed")),
            "{mode} item outcomes were not distinct completed rows: {execution}"
        );
        assert_eq!(
            automatic.exists(),
            automatic_survives,
            "{mode} automatic file"
        );
        assert_eq!(review.exists(), review_survives, "{mode} review file");
        assert_eq!(shared.exists(), shared_survives, "{mode} shared file");
        assert_eq!(
            std::fs::read(&user_edited).unwrap(),
            b"user edited after capture",
            "{mode} deleted a post-install user edit"
        );
        assert_eq!(
            std::fs::read(&unrelated).unwrap(),
            b"unrelated user file must survive"
        );
        let content_changed = execution["reconciled_into_review"]
            .as_array()
            .unwrap()
            .iter()
            .filter(|entry| entry["reason"].as_str() == Some("content_changed_since_capture"))
            .count();
        if mode == "custom" {
            assert_eq!(
                content_changed, 0,
                "unselected custom records are plan review, not reconciliation candidates: {execution}"
            );
        } else {
            assert_eq!(
                content_changed, 1,
                "{mode} did not reconcile the post-install user edit before mutation: {execution}"
            );
        }
    }
}

#[test]
fn trace_custom_selection_supports_file_and_registry_choices_and_protects_unselected_registry_content()
 {
    let temp = tempfile::tempdir().unwrap();
    let env = isolated_env(&temp);
    let registry = TraceRegistryFixture::new("custom-select");
    let traced_value = "TracedValue";
    let user_value = "UserAddedAfterCapture";
    write_fixture_registry_string(&registry.root, traced_value, "installer data");
    write_fixture_registry_string(&registry.root, user_value, "user data");
    let positive_key = format!(r"{}\Positive", registry.root);
    let trace_root = env.local_app_data.join("WCleaner Trace Custom Fixture");
    std::fs::create_dir_all(&trace_root).unwrap();
    let file = trace_root.join("custom-file.txt");
    std::fs::write(&file, b"custom file bytes").unwrap();
    let file_hash = sha256_hex(b"custom file bytes");
    let log = trace_log_with_records(
        "WCleaner Trace Custom Fixture",
        "wcleaner-trace-custom-fixture",
        "trace-wcleaner-trace-custom-fixture",
        vec![
            trace_file_record(
                1,
                "WCleaner Trace Custom Fixture/custom-file.txt",
                &file_hash,
            ),
            trace_registry_value_record(2, &registry.root, traced_value),
            trace_registry_key_record(3, &registry.root),
            trace_registry_value_record(4, &positive_key, traced_value),
            trace_registry_key_record(5, &positive_key),
        ],
    );
    let library_root = temp.path().join("trace-library");
    let library = wcleaner_trace_library::TraceLibrary::new(&library_root);
    library.install_log(&log).unwrap();
    let library_arg = library_root.display().to_string();

    let execute_args = |database_name: &str, mode: &str, select: &str| -> Vec<String> {
        vec![
            "trace".into(),
            "execute-uninstall".into(),
            "--log-name".into(),
            "WCleaner Trace Custom Fixture".into(),
            "--library".into(),
            library_arg.clone(),
            "--database".into(),
            temp.path().join(database_name).display().to_string(),
            "--approve".into(),
            "--mode".into(),
            mode.into(),
            "--select".into(),
            select.into(),
        ]
    };

    let (code, error, _) = cli_error_json(
        &execute_args("unknown-selection.db", "custom", "1,999"),
        &env.vars,
    );
    assert_eq!(code, 4, "{error}");
    assert_eq!(error["error"]["class"].as_str(), Some("target_invalid"));
    assert!(file.exists());
    assert!(fixture_registry_value_exists(&registry.root, traced_value));

    let (code, error, _) = cli_error_json(
        &execute_args("wrong-mode-selection.db", "complete", "1"),
        &env.vars,
    );
    assert_eq!(code, 4, "{error}");
    assert_eq!(error["error"]["class"].as_str(), Some("target_invalid"));
    assert!(file.exists());
    assert!(fixture_registry_value_exists(&registry.root, traced_value));

    let valid = cli_json(&execute_args("custom-valid.db", "custom", "1,2"), &env.vars);
    assert_eq!(
        valid["selected_sequences"]
            .as_array()
            .unwrap()
            .iter()
            .map(|sequence| sequence.as_u64().unwrap())
            .collect::<Vec<_>>(),
        vec![1, 2],
        "execution output did not echo the exact reviewed custom selection: {valid}"
    );
    assert_eq!(valid["execution"]["completed_items"].as_u64(), Some(2));
    assert_eq!(valid["execution"]["failed_items"].as_u64(), Some(0));
    assert!(
        valid["items"]
            .as_array()
            .unwrap()
            .iter()
            .all(|item| item["state"].as_str() == Some("completed")),
        "file and registry choices did not complete distinctly: {valid}"
    );
    assert!(!file.exists(), "selected file choice survived");
    assert!(
        !fixture_registry_value_exists(&registry.root, traced_value),
        "selected registry value choice survived"
    );
    assert!(
        fixture_registry_key_exists(&registry.root),
        "unselected registry key was implicitly removed"
    );
    assert!(
        fixture_registry_value_exists(&registry.root, user_value),
        "post-install user registry data was removed"
    );

    std::fs::write(&file, b"custom file bytes").unwrap();
    write_fixture_registry_string(&registry.root, traced_value, "installer data");
    let (code, error, stdout) = cli_error_json(
        &execute_args("custom-key-only.db", "custom", "3"),
        &env.vars,
    );
    assert_eq!(code, 5, "{error}");
    assert_eq!(error["error"]["class"].as_str(), Some("blocked_by_state"));
    assert!(
        stdout.trim().is_empty(),
        "blocked registry reconciliation emitted partial success output: {stdout}"
    );
    assert!(file.exists(), "unselected file was removed");
    assert!(
        fixture_registry_value_exists(&registry.root, traced_value),
        "unselected traced value was recursively removed with its parent key"
    );
    assert!(
        fixture_registry_value_exists(&registry.root, user_value),
        "post-install user registry data was recursively removed with its parent key"
    );

    let mixed = cli_json(&execute_args("custom-mixed.db", "custom", "2,3"), &env.vars);
    assert_eq!(mixed["execution"]["completed_items"].as_u64(), Some(1));
    assert_eq!(mixed["execution"]["failed_items"].as_u64(), Some(0));
    let reconciled = mixed["reconciled_into_review"]
        .as_array()
        .expect("registry parent must reconcile into review");
    assert_eq!(reconciled.len(), 1, "{mixed}");
    assert_eq!(
        reconciled[0]["reason"].as_str(),
        Some("registry_key_contains_unselected_items")
    );
    assert!(
        reconciled[0]["untraced_examples"]
            .to_string()
            .contains(user_value),
        "review evidence did not identify the post-install registry value: {mixed}"
    );
    assert!(file.exists(), "unselected file was removed");
    assert!(
        !fixture_registry_value_exists(&registry.root, traced_value),
        "selected registry value did not execute"
    );
    assert!(
        fixture_registry_key_exists(&registry.root),
        "reviewed registry parent was recursively removed"
    );
    assert!(
        fixture_registry_value_exists(&registry.root, user_value),
        "post-install user registry data was removed"
    );

    write_fixture_registry_string(&positive_key, traced_value, "installer data");
    let positive = cli_json(
        &execute_args("custom-positive.db", "custom", "4,5"),
        &env.vars,
    );
    assert_eq!(positive["execution"]["completed_items"].as_u64(), Some(2));
    assert_eq!(positive["execution"]["failed_items"].as_u64(), Some(0));
    assert!(
        positive["reconciled_into_review"]
            .as_array()
            .unwrap()
            .is_empty(),
        "fully selected registry key contents must not reconcile into review: {positive}"
    );
    assert!(
        !fixture_registry_key_exists(&positive_key),
        "fully selected registry key did not execute"
    );
    assert!(
        fixture_registry_key_exists(&registry.root),
        "positive child-key execution removed its unselected parent"
    );
    assert!(
        fixture_registry_value_exists(&registry.root, user_value),
        "positive child-key execution removed post-install parent data"
    );
}

#[test]
fn trace_partial_failure_reports_item_outcomes_and_rollback_restores_completed_file() {
    let temp = tempfile::tempdir().unwrap();
    let env = isolated_env(&temp);
    let registry = TraceRegistryFixture::new("partial-rollback");
    let registry_value = "TracedRollbackValue";
    // Depth-first execution must complete this intentionally deep registry
    // target before the shallower locked file can fail the batch, even though
    // the locked file has the earlier trace sequence.
    let registry_key_path = (0..12).fold(registry.root.clone(), |path, index| {
        format!(r"{path}\level{index:02}")
    });
    write_fixture_registry_string(
        &registry_key_path,
        registry_value,
        "registry original bytes",
    );
    let trace_root = env.local_app_data.join("WCleaner Trace Rollback Fixture");
    std::fs::create_dir_all(&trace_root).unwrap();
    let complete = trace_root.join("complete.txt");
    let locked = trace_root.join("locked.txt");
    let review = trace_root.join("review.txt");
    std::fs::write(&complete, b"completed file original bytes").unwrap();
    std::fs::write(&locked, b"locked file original bytes").unwrap();
    std::fs::write(&review, b"review file bytes").unwrap();
    let complete_hash = sha256_hex(b"completed file original bytes");
    let locked_hash = sha256_hex(b"locked file original bytes");
    let review_hash = sha256_hex(b"review file bytes");
    let log = trace_log_with_records(
        "WCleaner Trace Rollback Fixture",
        "wcleaner-trace-rollback-fixture",
        "trace-wcleaner-trace-rollback-fixture",
        vec![
            trace_file_record(
                1,
                "WCleaner Trace Rollback Fixture/complete.txt",
                &complete_hash,
            ),
            trace_file_record(
                2,
                "WCleaner Trace Rollback Fixture/locked.txt",
                &locked_hash,
            ),
            trace_registry_value_record(3, &registry_key_path, registry_value),
            review_file_record(
                4,
                "WCleaner Trace Rollback Fixture/review.txt",
                &review_hash,
                wcleaner_core::Confidence::Low,
                false,
                wcleaner_tracing::ReviewReason::LowOwnershipConfidence,
            ),
        ],
    );
    let library_root = temp.path().join("trace-library");
    let library = wcleaner_trace_library::TraceLibrary::new(&library_root);
    library.install_log(&log).unwrap();
    let database = temp.path().join("trace-rollback-history.db");
    let execute_args = vec![
        "trace".into(),
        "execute-uninstall".into(),
        "--log-name".into(),
        "WCleaner Trace Rollback Fixture".into(),
        "--library".into(),
        library_root.display().to_string(),
        "--database".into(),
        database.display().to_string(),
        "--approve".into(),
        "--mode".into(),
        "complete".into(),
    ];
    let lock = lock_fixture_file(&locked);
    let (code, error, stdout) = cli_error_json(&execute_args, &env.vars);
    assert_eq!(code, 1, "{error}");
    assert_eq!(
        error["error"]["class"].as_str(),
        Some("operational_failure")
    );
    let execution: serde_json::Value =
        serde_json::from_str(&stdout).unwrap_or_else(|parse_error| {
            panic!("partial traced-uninstall stdout was not JSON: {parse_error}; stdout={stdout}")
        });
    assert_eq!(execution["execution"]["completed_items"].as_u64(), Some(2));
    assert_eq!(execution["execution"]["failed_items"].as_u64(), Some(1));
    assert_eq!(
        execution["review_records_not_executed"].as_u64(),
        Some(1),
        "review-only record was not distinguished from executed partial outcomes: {execution}"
    );
    let items = execution["items"]
        .as_array()
        .expect("partial outcome must expose item rows");
    assert_eq!(items.len(), 3, "{execution}");
    let complete_item = items
        .iter()
        .find(|item| item["target"].to_string().contains("complete.txt"))
        .expect("completed item row missing");
    let locked_item = items
        .iter()
        .find(|item| item["target"].to_string().contains("locked.txt"))
        .expect("failed item row missing");
    let registry_item = items
        .iter()
        .find(|item| item["target"].to_string().contains(registry_value))
        .expect("registry item row missing");
    assert_eq!(complete_item["state"].as_str(), Some("completed"));
    assert_eq!(registry_item["state"].as_str(), Some("completed"));
    assert!(
        registry_item["backup_id"].as_str().is_some(),
        "completed registry item lacks rollback backup identity: {execution}"
    );
    assert!(
        complete_item["backup_id"].as_str().is_some(),
        "completed traced item lacks rollback backup identity: {execution}"
    );
    assert_eq!(locked_item["state"].as_str(), Some("failed"));
    assert!(
        !locked_item["error"].is_null(),
        "failed traced item lacks error evidence: {execution}"
    );
    assert_eq!(
        execution["post_execution_residues"]
            .as_array()
            .unwrap()
            .len(),
        1,
        "locked residue was not reported distinctly: {execution}"
    );
    assert!(
        execution["post_execution_residues"]
            .to_string()
            .contains("locked.txt"),
        "{execution}"
    );
    assert!(!complete.exists(), "completed traced file survived");
    assert!(
        !fixture_registry_value_exists(&registry_key_path, registry_value),
        "completed traced registry value survived"
    );
    assert!(locked.exists(), "locked file disappeared despite failure");
    assert_eq!(
        std::fs::read(&review).unwrap(),
        b"review file bytes",
        "review-only record was executed during a partial outcome"
    );

    let operation_id = execution["execution"]["operation_id"]
        .as_str()
        .expect("trace output must expose its operation id")
        .to_string();
    let rollback_plan_args = vec![
        "backup".into(),
        "rollback-plan".into(),
        "--database".into(),
        database.display().to_string(),
        "--vault".into(),
        env.backup_vault.display().to_string(),
        "--operation-id".into(),
        operation_id.clone(),
    ];
    let rollback_plan = cli_json(&rollback_plan_args, &env.vars);
    assert_eq!(rollback_plan["read_only"].as_bool(), Some(true));
    assert_eq!(
        rollback_plan["backups"].as_array().unwrap().len(),
        3,
        "rollback plan lost one traced file/registry backup: {rollback_plan}"
    );
    assert_eq!(
        rollback_plan["pending_backup_ids"]
            .as_array()
            .unwrap()
            .len(),
        2,
        "completed traced file/registry backups were not pending rollback: {rollback_plan}"
    );
    assert_eq!(
        rollback_plan["already_restored_backup_ids"]
            .as_array()
            .unwrap()
            .len(),
        1,
        "failed locked item was not recognized as already in its exact pre-mutation state: {rollback_plan}"
    );
    let rollback_args = vec![
        "backup".into(),
        "rollback".into(),
        "--database".into(),
        database.display().to_string(),
        "--vault".into(),
        env.backup_vault.display().to_string(),
        "--operation-id".into(),
        operation_id,
        "--confirm".into(),
    ];
    let rollback = cli_json(&rollback_args, &env.vars);
    assert_eq!(
        rollback["restored_backup_ids"].as_array().unwrap().len(),
        2,
        "rollback did not restore exactly the completed traced file and registry items: {rollback}"
    );
    assert_eq!(
        rollback["already_restored_backup_ids"]
            .as_array()
            .unwrap()
            .len(),
        1,
        "the failed locked item's exact pre-mutation state was not recognized without rewriting it: {rollback}"
    );
    assert_eq!(rollback["rollback_complete"].as_bool(), Some(true));
    assert_eq!(
        std::fs::read(&complete).unwrap(),
        b"completed file original bytes",
        "rollback did not round-trip the completed traced file bytes"
    );
    assert_eq!(
        read_fixture_registry_string(&registry_key_path, registry_value),
        "registry original bytes",
        "rollback did not round-trip the completed traced registry value"
    );
    drop(lock);
    assert_eq!(
        std::fs::read(&locked).unwrap(),
        b"locked file original bytes",
        "locked file was mutated despite failed traced execution"
    );
}

#[test]
fn browser_extension_batch_executes_in_exact_profile_and_preserves_negative_controls() {
    let temp = tempfile::tempdir().unwrap();
    let env = isolated_env(&temp);
    let cli = cli_program();
    write_firefox_profile(
        &env.roaming_app_data,
        "abc.default-release",
        &[
            ("tabmix@example.invalid", "Tab Mix"),
            ("builtwith@example.invalid", "BuiltWith"),
            ("control@example.invalid", "Control"),
        ],
    );
    write_firefox_profile(
        &env.roaming_app_data,
        "xyz.custom",
        &[("other-tabmix@example.invalid", "Tab Mix")],
    );

    let plan_args = vec!["/be".into(), "Tab Mix;BuiltWith".into(), "/firefox".into()];
    let plan = {
        let output = cli_output_for_program(&cli, &plan_args, &env.vars);
        assert!(
            output.status.success(),
            "browser extension plan failed: status={:?}\nstdout={}\nstderr={}",
            output.status,
            String::from_utf8_lossy(&output.stdout),
            String::from_utf8_lossy(&output.stderr)
        );
        serde_json::from_slice::<serde_json::Value>(&output.stdout).unwrap()
    };
    assert_eq!(plan["read_only"].as_bool(), Some(true));
    assert_eq!(plan["mutation_enabled"].as_bool(), Some(false));
    assert_eq!(plan["extension_count"].as_u64(), Some(2));

    let database = temp.path().join("browser-history.db");
    let execute_args = vec![
        "/be".into(),
        "Tab Mix;BuiltWith".into(),
        "/firefox".into(),
        "--execute".into(),
        "--approve".into(),
        "--database".into(),
        database.display().to_string(),
    ];
    let mut execute_env = env.vars.clone();
    execute_env.push((
        wcleaner_windows::TEST_RUNNING_PROCESSES_ENV,
        "1:fixture-host-process.exe".into(),
    ));
    let output = cli_output_for_program(&cli, &execute_args, &execute_env);
    assert!(
        output.status.success(),
        "browser extension removal failed: status={:?}\nstdout={}\nstderr={}",
        output.status,
        String::from_utf8_lossy(&output.stdout),
        String::from_utf8_lossy(&output.stderr)
    );
    let execution: serde_json::Value = serde_json::from_slice(&output.stdout).unwrap();
    assert_eq!(execution["execution"]["completed_items"].as_u64(), Some(1));
    assert_eq!(execution["execution"]["failed_items"].as_u64(), Some(0));
    assert_eq!(
        execution["removal_results"]["status"].as_str(),
        Some("recorded")
    );
    assert_eq!(
        execution["removal_results"]["details"][0]["completion"].as_str(),
        Some("verified"),
        "batch removal was not verified end-to-end: {execution}"
    );
    assert_eq!(
        execution["removal_results"]["details"][0]["payload_quarantine"]
            .as_array()
            .map(Vec::len),
        Some(2),
        "selected payloads were not both quarantined before metadata mutation: {execution}"
    );

    let selected_profile = env
        .roaming_app_data
        .join("Mozilla")
        .join("Firefox")
        .join("Profiles")
        .join("abc.default-release");
    let after_text = std::fs::read_to_string(selected_profile.join("extensions.json")).unwrap();
    let after: serde_json::Value = serde_json::from_str(&after_text).unwrap();
    let remaining = after["addons"]
        .as_array()
        .unwrap()
        .iter()
        .filter_map(|addon| addon["id"].as_str())
        .collect::<Vec<_>>();
    assert_eq!(remaining, vec!["control@example.invalid"], "{after_text}");
    let selected_payload_dir = selected_profile.join("extensions");
    for removed_id in ["tabmix@example.invalid", "builtwith@example.invalid"] {
        assert!(
            !selected_payload_dir
                .join(format!("{removed_id}.xpi"))
                .exists(),
            "selected extension payload survived removal"
        );
    }
    assert_eq!(
        std::fs::read(selected_payload_dir.join("control@example.invalid.xpi")).unwrap(),
        b"fixture payload for control@example.invalid"
    );
    let other_profile_root = env
        .roaming_app_data
        .join("Mozilla")
        .join("Firefox")
        .join("Profiles")
        .join("xyz.custom");
    assert!(
        std::fs::read_to_string(other_profile_root.join("extensions.json"))
            .unwrap()
            .contains("other-tabmix@example.invalid"),
        "the other profile lost its unrelated same-name extension"
    );
    assert_eq!(
        std::fs::read(
            other_profile_root
                .join("extensions")
                .join("other-tabmix@example.invalid.xpi")
        )
        .unwrap(),
        b"fixture payload for other-tabmix@example.invalid"
    );
    assert!(
        database.is_file(),
        "approved browser operation did not journal machine-readable history"
    );
    let operation_id = execution["execution"]["operation_id"]
        .as_str()
        .expect("browser output must expose its operation id");
    let payloads = completed_item_payloads(&database, operation_id);
    assert_eq!(payloads.len(), 1, "journal lost the browser batch item");
    assert_eq!(
        payloads[0]["result"]["firefox_extension_batch_removal"]["completion"].as_str(),
        Some("verified"),
        "browser batch history lacks verified completion evidence: {payloads:?}"
    );
}

#[test]
fn denied_elevation_is_cancelled_before_secure_delete_mutation_or_history() {
    let temp = tempfile::tempdir().unwrap();
    let env = isolated_env(&temp);
    let target = env.user_profile.join("denied-elevation-target.txt");
    let database = temp.path().join("denied-elevation-history.db");
    std::fs::write(&target, b"must survive denied elevation").unwrap();

    let scan_args = secure_delete_args(&target, &database, true);
    let scan = cli_json(&scan_args, &env.vars);
    let fingerprint = scan["preview"]["fingerprint"]
        .as_str()
        .expect("scan-only review must emit a fingerprint");

    let cli = cli_program();
    let mut execute_args = secure_delete_args(&target, &database, false);
    execute_args.push("--confirm-irreversible".into());
    execute_args.push("--approval-fingerprint".into());
    execute_args.push(fingerprint.into());
    let cancelled_env = env_with_cancelled_launch_override(&env);
    let output = cli_output_for_program(&cli, &execute_args, &cancelled_env);

    assert_eq!(output.status.code(), Some(6));
    let stderr: serde_json::Value =
        serde_json::from_slice(&output.stderr).unwrap_or_else(|error| {
            panic!(
                "denied-elevation stderr was not JSON: {error}; stderr={}",
                String::from_utf8_lossy(&output.stderr)
            )
        });
    assert_eq!(stderr["error"]["class"].as_str(), Some("cancelled"));
    assert!(
        stderr["error"]["message"]
            .as_str()
            .is_some_and(|message| message.contains("elevated helper launch was cancelled")),
        "unexpected denial error: {stderr}"
    );
    assert!(
        output.stdout.is_empty(),
        "denied elevation emitted partial stdout: {}",
        String::from_utf8_lossy(&output.stdout)
    );
    assert_eq!(
        std::fs::read(&target).unwrap(),
        b"must survive denied elevation"
    );
    assert!(
        !database.exists(),
        "denied elevation created a history database"
    );
}

#[test]
fn pending_restart_resume_fails_before_elevation_until_boot_time_changes() {
    let temp = tempfile::tempdir().unwrap();
    let env = isolated_env(&temp);
    let database = temp.path().join("pending-restart-history.db");
    let operation_id = "cli-restart-fixture";
    let boot = wcleaner_windows::approximate_boot_time_epoch_seconds()
        .expect("Windows boot-time evidence must be available for this fixture");
    let target = wcleaner_core::CleanupTarget::InstallEntry {
        stable_id: "restart-fixture-stable-id".into(),
        expected_identity_sha256: "a".repeat(64),
        approved_unsigned_sha256: None,
    };
    let now = std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .unwrap()
        .as_secs();
    let user_sid = wcleaner_windows::current_user_sid()
        .expect("current user SID must be available on Windows");
    let plan = wcleaner_core::OperationPlan {
        id: operation_id.into(),
        module: wcleaner_core::Module::DesktopUninstall,
        account_scope: wcleaner_core::AccountScope::CurrentUser,
        scan_intensity: None,
        targets: vec![target.clone()],
        requested_by_sid: user_sid,
        created_epoch_seconds: now,
    };
    let mut store = wcleaner_storage::Store::open(&database).unwrap();
    store
        .record_operation(&plan, wcleaner_storage::OperationState::PendingRestart, now)
        .unwrap();
    store
        .record_item_checkpoint(
            &plan.id,
            &target,
            wcleaner_storage::OperationItemState::Completed,
            &serde_json::json!({
                "result": {
                    "success": true,
                    "exit_code": 3010,
                    "outcome": "reboot_required",
                    "boot_time_epoch_seconds": boot,
                },
                "forced_msi": false,
                "prefer_quiet": false,
            }),
            now + 1,
        )
        .unwrap();
    drop(store);

    let cli = cli_program();
    for args in [
        vec![
            "uninstall".into(),
            "resume-vendor-batch".into(),
            "--operation-id".into(),
            operation_id.into(),
            "--database".into(),
            database.display().to_string(),
            "--approve".into(),
        ],
        vec![
            "recover".into(),
            "resume".into(),
            "--operation-id".into(),
            operation_id.into(),
            "--database".into(),
            database.display().to_string(),
            "--approve".into(),
        ],
    ] {
        let output = cli_output_for_program(&cli, &args, &env.vars);
        assert_eq!(
            output.status.code(),
            Some(5),
            "resume unexpectedly did not fail closed: stdout={} stderr={}",
            String::from_utf8_lossy(&output.stdout),
            String::from_utf8_lossy(&output.stderr)
        );
        let stderr: serde_json::Value =
            serde_json::from_slice(&output.stderr).unwrap_or_else(|error| {
                panic!(
                    "restart-resume stderr was not JSON: {error}; stderr={}",
                    String::from_utf8_lossy(&output.stderr)
                )
            });
        assert_eq!(stderr["error"]["class"].as_str(), Some("blocked_by_state"));
        assert!(
            stderr["error"]["message"]
                .as_str()
                .is_some_and(|message| message.contains("requires a system restart")),
            "resume failure did not preserve the restart-specific reason: {stderr}"
        );
        assert!(
            output.stdout.is_empty(),
            "blocked resume emitted partial stdout: {}",
            String::from_utf8_lossy(&output.stdout)
        );
    }

    let store = wcleaner_storage::Store::open(&database).unwrap();
    assert_eq!(
        store.operation_state(operation_id).unwrap().as_deref(),
        Some("pending_restart"),
        "failed pre-elevation validation mutated the durable operation state"
    );
}

#[test]
fn restart_resume_executes_remaining_file_target_after_boot_time_changes() {
    let temp = tempfile::tempdir().unwrap();
    let env = isolated_env(&temp);
    let cli = cli_program();
    let database = temp.path().join("post-restart-history.db");
    let operation_id = "cli-post-restart-resume-fixture";
    let boot = wcleaner_windows::approximate_boot_time_epoch_seconds()
        .expect("Windows boot-time evidence must be available for this fixture");
    let completed_target = wcleaner_core::CleanupTarget::File {
        path: temp
            .path()
            .join("already-completed-before-restart.dat")
            .display()
            .to_string(),
    };
    let pending_path = temp.path().join("remaining-after-restart.dat");
    let control_path = temp.path().join("restart-control.txt");
    std::fs::write(&pending_path, b"remaining fixture must be removed").unwrap();
    std::fs::write(&control_path, b"restart negative control must survive").unwrap();
    let pending_target = wcleaner_core::CleanupTarget::File {
        path: pending_path.display().to_string(),
    };
    let now = std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .unwrap()
        .as_secs();
    let user_sid = wcleaner_windows::current_user_sid()
        .expect("current user SID must be available on Windows");
    let plan = wcleaner_core::OperationPlan {
        id: operation_id.into(),
        module: wcleaner_core::Module::DesktopUninstall,
        account_scope: wcleaner_core::AccountScope::CurrentUser,
        scan_intensity: None,
        targets: vec![completed_target.clone(), pending_target],
        requested_by_sid: user_sid,
        created_epoch_seconds: now,
    };
    let mut store = wcleaner_storage::Store::open(&database).unwrap();
    store
        .record_operation(&plan, wcleaner_storage::OperationState::PendingRestart, now)
        .unwrap();
    store
        .record_item_checkpoint(
            &plan.id,
            &completed_target,
            wcleaner_storage::OperationItemState::Completed,
            &serde_json::json!({
                "result": {
                    "status": "completed",
                    "outcome": "reboot_required",
                    "boot_time_epoch_seconds": boot.saturating_sub(60),
                }
            }),
            now + 1,
        )
        .unwrap();
    drop(store);

    let output = cli_output_for_program(
        &cli,
        &[
            "recover".into(),
            "resume".into(),
            "--operation-id".into(),
            operation_id.into(),
            "--database".into(),
            database.display().to_string(),
            "--approve".into(),
        ],
        &env.vars,
    );
    assert!(
        output.status.success(),
        "post-restart resume failed: status={:?}\nstdout={}\nstderr={}",
        output.status,
        String::from_utf8_lossy(&output.stdout),
        String::from_utf8_lossy(&output.stderr)
    );
    let execution: serde_json::Value = serde_json::from_slice(&output.stdout).unwrap();
    assert_eq!(execution["completed_items"].as_u64(), Some(1));
    assert_eq!(execution["failed_items"].as_u64(), Some(0));
    assert_eq!(execution["cancelled"].as_bool(), Some(false));
    assert_eq!(execution["pending_restart"].as_bool(), Some(false));
    assert!(
        !pending_path.exists(),
        "remaining approved file target survived post-restart resume"
    );
    assert_eq!(
        std::fs::read(&control_path).unwrap(),
        b"restart negative control must survive"
    );
    let store = wcleaner_storage::Store::open(&database).unwrap();
    assert_eq!(
        store.operation_state(operation_id).unwrap().as_deref(),
        Some("completed"),
        "post-restart resume did not journal completion"
    );
    drop(store);
    let payloads = completed_item_payloads(&database, operation_id);
    assert!(
        payloads
            .iter()
            .any(|payload| payload["result"]["file_backup"]["backup_id"]
                .as_str()
                .is_some()),
        "post-restart resume history lacks verified file-backup evidence: {payloads:?}"
    );
}
