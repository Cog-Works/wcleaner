#![cfg(windows)]

use std::io::{BufRead, Write};
use std::process::{Command, Stdio};
use std::sync::atomic::{AtomicUsize, Ordering};
use wcleaner_core::{
    AccountScope, Approval, CleanupTarget, Module, OperationPlan, PrivilegedOperation,
    PrivilegedRequest, RegistryView,
};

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
            r"HKCU\Software\WCleaner\Fixtures\wc50-worker-{test_name}-{}-{sequence}-{nanos}",
            std::process::id()
        );
        Self { root }
    }

    fn user_key(&self, suffix: &str) -> String {
        format!(r"{}\HKCU\{suffix}", self.root)
    }
}

impl Drop for RegistryFixture {
    fn drop(&mut self) {
        let _ = wcleaner_windows::delete_registry_key(&RegistryView::X64, &self.root);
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
    wcleaner_windows::registry_value_exists(&RegistryView::X64, key_path, value_name).unwrap()
}

fn now_epoch_seconds() -> u64 {
    std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .unwrap()
        .as_secs()
}

fn operation_plan(
    test_name: &str,
    module: Module,
    targets: Vec<CleanupTarget>,
) -> (OperationPlan, Approval, u64) {
    let now = now_epoch_seconds();
    let unique = format!(
        "wc50-{test_name}-{}-{}",
        std::process::id(),
        NEXT_FIXTURE.fetch_add(1, Ordering::Relaxed)
    );
    let plan = OperationPlan {
        id: unique,
        module,
        account_scope: AccountScope::CurrentUser,
        scan_intensity: Some(wcleaner_core::ScanIntensity::Safe),
        targets,
        requested_by_sid: wcleaner_windows::current_user_sid()
            .expect("privacy-history tests require the current Windows user SID"),
        created_epoch_seconds: now,
    };
    let approval = Approval {
        operation_id: plan.id.clone(),
        plan_fingerprint: plan.fingerprint(),
        account_scope: plan.account_scope.clone(),
        granted_by_sid: plan.requested_by_sid.clone(),
        expires_epoch_seconds: now + 300,
    };
    (plan, approval, now)
}

fn wait_for_port(secret_path: &std::path::Path) -> u16 {
    for _ in 0..200 {
        if let Ok(contents) = std::fs::read_to_string(secret_path)
            && let Some(port) = contents.lines().nth(1).and_then(|line| line.parse().ok())
        {
            return port;
        }
        std::thread::sleep(std::time::Duration::from_millis(25));
    }
    panic!("worker did not publish an IPC port");
}

struct EngineWorkerSession {
    child: std::process::Child,
    writer: std::net::TcpStream,
    reader: std::io::BufReader<std::net::TcpStream>,
    plan: OperationPlan,
    approval: Approval,
    now_epoch_seconds: u64,
}

impl EngineWorkerSession {
    fn spawn(
        temp: &std::path::Path,
        plan: OperationPlan,
        approval: Approval,
        now_epoch_seconds: u64,
    ) -> Self {
        let secret_path = temp.join(format!("{}-ipc.secret", plan.id));
        let secret = format!("wc50-test-session-secret-{}-0123456789abcdef", plan.id);
        assert!(secret.len() >= 32);
        std::fs::write(&secret_path, format!("{secret}\n")).unwrap();
        let vault = temp.join("backup-vault");
        let mut child = Command::new(env!("CARGO_BIN_EXE_wcleaner-elevated-worker"))
            .env("WCLEANER_BACKUP_VAULT", &vault)
            .args(["--ipc", &secret_path.to_string_lossy()])
            .stdout(Stdio::null())
            .stderr(Stdio::null())
            .spawn()
            .unwrap();
        let port = wait_for_port(&secret_path);
        let mut writer = std::net::TcpStream::connect((std::net::Ipv4Addr::LOCALHOST, port))
            .unwrap_or_else(|error| {
                let _ = child.kill();
                panic!("failed to connect to worker IPC: {error}");
            });
        writer
            .set_read_timeout(Some(std::time::Duration::from_secs(10)))
            .unwrap();
        let reader = std::io::BufReader::new(writer.try_clone().unwrap());
        let hello = wcleaner_core::PrivilegedSessionHello {
            protocol_version: wcleaner_core::PRIVILEGED_IPC_PROTOCOL_VERSION,
            operation_id: plan.id.clone(),
            plan_fingerprint: plan.fingerprint(),
            requesting_user_sid: plan.requested_by_sid.clone(),
            session_secret: secret,
        };
        writer
            .write_all((serde_json::to_string(&hello).unwrap() + "\n").as_bytes())
            .unwrap();
        writer.flush().unwrap();
        let mut reader = reader;
        let mut line = String::new();
        reader.read_line(&mut line).unwrap();
        assert!(
            line.contains("ready"),
            "worker did not authenticate: {line}"
        );
        Self {
            child,
            writer,
            reader,
            plan,
            approval,
            now_epoch_seconds,
        }
    }
}

impl Drop for EngineWorkerSession {
    fn drop(&mut self) {
        let _ = self.child.kill();
        let _ = self.child.wait();
    }
}

impl wcleaner_engine::ItemExecutor for EngineWorkerSession {
    fn execute(&mut self, target: &CleanupTarget) -> Result<serde_json::Value, String> {
        let operation = match target {
            CleanupTarget::File { path } | CleanupTarget::Directory { path } => {
                PrivilegedOperation::QuarantineFile {
                    operation_id: self.plan.id.clone(),
                    path: path.clone(),
                }
            }
            CleanupTarget::RegistryKey { path, view } => PrivilegedOperation::DeleteRegistryKey {
                operation_id: self.plan.id.clone(),
                key_path: path.clone(),
                view: view.clone(),
            },
            CleanupTarget::RegistryValue {
                key_path,
                value_name,
                view,
            } => PrivilegedOperation::DeleteRegistryValue {
                operation_id: self.plan.id.clone(),
                key_path: key_path.clone(),
                value_name: value_name.clone(),
                view: view.clone(),
            },
            other => {
                return Err(format!(
                    "unsupported privacy-history test target: {other:?}"
                ));
            }
        };
        let request = PrivilegedRequest {
            plan: self.plan.clone(),
            approval: self.approval.clone(),
            operation,
            executing_user_sid: self.plan.requested_by_sid.clone(),
            now_epoch_seconds: self.now_epoch_seconds,
        };
        self.writer
            .write_all((serde_json::to_string(&request).unwrap() + "\n").as_bytes())
            .map_err(|error| error.to_string())?;
        self.writer.flush().map_err(|error| error.to_string())?;
        let mut line = String::new();
        self.reader
            .read_line(&mut line)
            .map_err(|error| error.to_string())?;
        let response: serde_json::Value =
            serde_json::from_str(&line).map_err(|error| error.to_string())?;
        if response.get("status").and_then(serde_json::Value::as_str) == Some("completed") {
            Ok(response)
        } else {
            Err(format!(
                "worker rejected or failed approved item: {response}"
            ))
        }
    }
}

fn execute_with_real_worker(
    temp: &std::path::Path,
    test_name: &str,
    module: Module,
    targets: Vec<CleanupTarget>,
) -> (
    wcleaner_engine::ExecutionReport,
    wcleaner_storage::Store,
    String,
) {
    let (plan, approval, now) = operation_plan(test_name, module, targets);
    let operation_id = plan.id.clone();
    let session_plan = plan.clone();
    let session_approval = approval.clone();
    let mut session = EngineWorkerSession::spawn(temp, session_plan, session_approval, now);
    let database = temp.join(format!("{test_name}-history.db"));
    let mut store = wcleaner_storage::Store::open(&database).unwrap();
    let mut never_cancel = || false;
    let report = wcleaner_engine::execute_plan(
        &mut store,
        &plan,
        &approval,
        &mut session,
        &mut never_cancel,
        now,
    )
    .unwrap();
    (report, store, operation_id)
}

#[test]
fn engine_and_real_worker_clear_selected_office_mrus_across_versions_only() {
    let temp = tempfile::tempdir().unwrap();
    let fixture_a = RegistryFixture::new("office-a");
    let fixture_b = RegistryFixture::new("office-b");
    let office_a = fixture_a.user_key(r"Software\Microsoft\Office");
    let office_b = fixture_b.user_key(r"Software\Microsoft\Office");
    let word16 = format!(r"{office_a}\16.0\Word\File MRU");
    write_fixture_string(&word16, "Item 1", "user-a-word-one");
    write_fixture_string(&word16, "Item 2", "user-a-word-two");
    write_fixture_string(&word16, "Max Display", "50");
    let word16_account = format!(r"{office_a}\16.0\Word\User MRU\LiveId_synthetic\File MRU");
    write_fixture_string(&word16_account, "Item 1", "user-a-account-one");
    write_fixture_string(&word16_account, "Max Display", "50");
    let excel15 = format!(r"{office_a}\15.0\Excel\File MRU");
    write_fixture_string(&excel15, "Item 1", "user-a-parallel-version");
    let outlook16 = format!(r"{office_a}\16.0\Outlook\File MRU");
    write_fixture_string(&outlook16, "Item 1", "outlook-must-survive");
    let word11 = format!(r"{office_a}\11.0\Word\File MRU");
    write_fixture_string(&word11, "Item 1", "legacy-must-survive");
    let sibling_word16 = format!(r"{office_b}\16.0\Word\File MRU");
    write_fixture_string(&sibling_word16, "Item 1", "sibling-user-must-survive");
    let office_recent = temp
        .path()
        .join("user-a")
        .join("AppData")
        .join("Roaming")
        .join("Microsoft")
        .join("Office")
        .join("Recent");
    std::fs::create_dir_all(&office_recent).unwrap();
    let unselected_recent_link = office_recent.join("unselected.lnk");
    std::fs::write(&unselected_recent_link, "unselected office-recent category").unwrap();

    let targets = vec![
        CleanupTarget::RegistryValue {
            key_path: word16.clone(),
            value_name: "Item 1".into(),
            view: RegistryView::X64,
        },
        CleanupTarget::RegistryValue {
            key_path: word16.clone(),
            value_name: "Item 2".into(),
            view: RegistryView::X64,
        },
        CleanupTarget::RegistryValue {
            key_path: word16_account.clone(),
            value_name: "Item 1".into(),
            view: RegistryView::X64,
        },
        CleanupTarget::RegistryValue {
            key_path: excel15.clone(),
            value_name: "Item 1".into(),
            view: RegistryView::X64,
        },
    ];
    let (report, store, operation_id) =
        execute_with_real_worker(temp.path(), "office-mru", Module::OfficeHistory, targets);
    assert_eq!(report.completed_items, 4, "{report:?}");
    assert_eq!(report.failed_items, 0, "{report:?}");
    assert!(!report.cancelled, "{report:?}");
    assert_eq!(
        store.operation_state(&operation_id).unwrap().as_deref(),
        Some("completed")
    );

    assert!(!registry_value_exists(&word16, "Item 1"));
    assert!(!registry_value_exists(&word16, "Item 2"));
    assert!(!registry_value_exists(&word16_account, "Item 1"));
    assert!(!registry_value_exists(&excel15, "Item 1"));
    assert!(registry_value_exists(&word16, "Max Display"));
    assert!(registry_value_exists(&word16_account, "Max Display"));
    assert!(registry_value_exists(&outlook16, "Item 1"));
    assert!(registry_value_exists(&word11, "Item 1"));
    assert!(registry_value_exists(&sibling_word16, "Item 1"));
    assert!(
        unselected_recent_link.exists(),
        "the unselected office-recent category must survive file-mru cleanup"
    );
}

#[test]
fn engine_and_real_worker_clear_selected_temp_items_and_preserve_other_users_and_documents() {
    let temp = tempfile::tempdir().unwrap();
    let user_a_temp = temp.path().join("user-a").join("Temp");
    let user_b_temp = temp.path().join("user-b").join("Temp");
    std::fs::create_dir_all(&user_a_temp).unwrap();
    std::fs::create_dir_all(&user_b_temp).unwrap();
    let cache = user_a_temp.join("cache.tmp");
    let scratch = user_a_temp.join("scratch");
    std::fs::create_dir_all(&scratch).unwrap();
    std::fs::write(&cache, "temporary cache").unwrap();
    std::fs::write(scratch.join("inner.tmp"), "temporary nested data").unwrap();
    let protected_document = user_a_temp.join("report.docx");
    std::fs::write(&protected_document, "protected document").unwrap();
    let shell_metadata = user_a_temp.join("desktop.ini");
    std::fs::write(&shell_metadata, "shell metadata").unwrap();
    let sibling_file = user_b_temp.join("gamma.tmp");
    std::fs::write(&sibling_file, "sibling user temp data").unwrap();
    let original_document = temp.path().join("original-report.docx");
    std::fs::write(&original_document, "original document outside temp").unwrap();
    let fixture = RegistryFixture::new("windows-unselected-categories");
    let dialog_key = fixture.user_key(
        r"Software\Microsoft\Windows\CurrentVersion\Explorer\ComDlg32\OpenSavePidlMRU\docx",
    );
    write_fixture_string(&dialog_key, "0", "unselected dialog history");
    let recent_dir = temp
        .path()
        .join("user-a")
        .join("AppData")
        .join("Roaming")
        .join("Microsoft")
        .join("Windows")
        .join("Recent");
    let jump_list_dir = recent_dir.join("AutomaticDestinations");
    std::fs::create_dir_all(&jump_list_dir).unwrap();
    let unselected_recent = recent_dir.join("recent.lnk");
    let unselected_jump_list = jump_list_dir.join("jump.automaticDestinations-ms");
    std::fs::write(&unselected_recent, "unselected recent category").unwrap();
    std::fs::write(&unselected_jump_list, "unselected jump-list category").unwrap();

    let targets = vec![
        CleanupTarget::File {
            path: cache.display().to_string(),
        },
        CleanupTarget::Directory {
            path: scratch.display().to_string(),
        },
    ];
    let (report, store, operation_id) =
        execute_with_real_worker(temp.path(), "windows-temp", Module::WindowsHistory, targets);
    assert_eq!(report.completed_items, 2, "{report:?}");
    assert_eq!(report.failed_items, 0, "{report:?}");
    assert_eq!(
        store.operation_state(&operation_id).unwrap().as_deref(),
        Some("completed")
    );
    assert!(!cache.exists());
    assert!(!scratch.exists());
    assert!(protected_document.exists());
    assert!(shell_metadata.exists());
    assert!(sibling_file.exists());
    assert!(original_document.exists());
    assert!(unselected_recent.exists());
    assert!(unselected_jump_list.exists());
    assert!(registry_value_exists(&dialog_key, "0"));
}

#[test]
fn engine_marks_locked_temp_file_failed_without_forcing_or_reporting_success() {
    let temp = tempfile::tempdir().unwrap();
    let category = temp.path().join("user-a").join("Temp");
    std::fs::create_dir_all(&category).unwrap();
    let deletable = category.join("aa-cache.tmp");
    std::fs::write(&deletable, "temporary cache").unwrap();
    let locked = category.join("zz-locked-worker.exe");
    std::fs::copy(env!("CARGO_BIN_EXE_wcleaner-elevated-worker"), &locked).unwrap();
    let ipc_secret = temp.path().join("locked-worker-ipc.secret");
    std::fs::write(
        &ipc_secret,
        "locked-worker-test-secret-012345678901234567890\n",
    )
    .unwrap();
    let mut locked_child = Command::new(&locked)
        .env(
            "WCLEANER_BACKUP_VAULT",
            temp.path().join("locked-worker-vault"),
        )
        .args(["--ipc", &ipc_secret.to_string_lossy()])
        .stdout(Stdio::null())
        .stderr(Stdio::null())
        .spawn()
        .unwrap();

    let targets = vec![
        CleanupTarget::File {
            path: deletable.display().to_string(),
        },
        CleanupTarget::File {
            path: locked.display().to_string(),
        },
    ];
    let (report, store, operation_id) =
        execute_with_real_worker(temp.path(), "locked-temp", Module::WindowsHistory, targets);
    assert_eq!(report.completed_items, 1, "{report:?}");
    assert_eq!(report.failed_items, 1, "{report:?}");
    assert!(!report.cancelled, "{report:?}");
    assert_eq!(
        store.operation_state(&operation_id).unwrap().as_deref(),
        Some("failed")
    );
    assert!(!deletable.exists());
    assert!(
        locked.exists(),
        "a locked executable must remain in place rather than being forced"
    );
    let history = store.operation_history(10).unwrap();
    let operation = history
        .iter()
        .find(|operation| operation.operation_id == operation_id)
        .unwrap();
    assert!(
        operation
            .items
            .iter()
            .any(|item| item.state == "failed" && item.target_json.contains("zz-locked-worker")),
        "{operation:?}"
    );

    drop(store);
    let _ = locked_child.kill();
    let _ = locked_child.wait();
}
