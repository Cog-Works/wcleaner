use std::io::Write;
use std::process::{Command, Stdio};
use wcleaner_core::{
    AccountScope, Approval, CleanupTarget, Module, OperationPlan, PrivilegedOperation,
    PrivilegedRequest, RegistryView, ScanIntensity::Safe,
};

fn valid_request(path: &std::path::Path) -> PrivilegedRequest {
    let plan = OperationPlan {
        id: "op-1".into(),
        module: Module::DesktopUninstall,
        account_scope: AccountScope::Machine,
        scan_intensity: Some(Safe),
        targets: vec![CleanupTarget::File {
            path: path.display().to_string(),
        }],
        requested_by_sid: "S-1-5-user".into(),
        created_epoch_seconds: 10,
    };
    PrivilegedRequest {
        approval: Approval {
            operation_id: plan.id.clone(),
            plan_fingerprint: plan.fingerprint(),
            account_scope: plan.account_scope.clone(),
            granted_by_sid: plan.requested_by_sid.clone(),
            expires_epoch_seconds: 100,
        },
        operation: PrivilegedOperation::DeleteApprovedTargets {
            operation_id: plan.id.clone(),
        },
        executing_user_sid: plan.requested_by_sid.clone(),
        now_epoch_seconds: 20,
        plan,
    }
}

fn windows_tool_request(
    target_spec: wcleaner_core::windows_tools::WindowsToolLaunchSpec,
    operation_spec: wcleaner_core::windows_tools::WindowsToolLaunchSpec,
) -> PrivilegedRequest {
    let plan = OperationPlan {
        id: "op-windows-tool-launch".into(),
        module: Module::WindowsTools,
        account_scope: AccountScope::Machine,
        scan_intensity: None,
        targets: vec![CleanupTarget::WindowsToolLaunch { spec: target_spec }],
        requested_by_sid: "S-1-5-user".into(),
        created_epoch_seconds: 10,
    };
    PrivilegedRequest {
        approval: Approval {
            operation_id: plan.id.clone(),
            plan_fingerprint: plan.fingerprint(),
            account_scope: plan.account_scope.clone(),
            granted_by_sid: plan.requested_by_sid.clone(),
            expires_epoch_seconds: 100,
        },
        operation: PrivilegedOperation::LaunchWindowsTool {
            operation_id: plan.id.clone(),
            spec: operation_spec,
        },
        executing_user_sid: plan.requested_by_sid.clone(),
        now_epoch_seconds: 20,
        plan,
    }
}

fn missing_registry_request() -> PrivilegedRequest {
    let plan = OperationPlan {
        id: "op-missing-registry".into(),
        module: Module::DesktopUninstall,
        account_scope: AccountScope::CurrentUser,
        scan_intensity: Some(Safe),
        targets: vec![CleanupTarget::RegistryKey {
            path: r"HKCU\Software\WCleanerMissingFixtureForIdempotence".into(),
            view: RegistryView::X64,
        }],
        requested_by_sid: "S-1-5-user".into(),
        created_epoch_seconds: 10,
    };
    PrivilegedRequest {
        approval: Approval {
            operation_id: plan.id.clone(),
            plan_fingerprint: plan.fingerprint(),
            account_scope: plan.account_scope.clone(),
            granted_by_sid: plan.requested_by_sid.clone(),
            expires_epoch_seconds: 100,
        },
        operation: PrivilegedOperation::DeleteApprovedTargets {
            operation_id: plan.id.clone(),
        },
        executing_user_sid: plan.requested_by_sid.clone(),
        now_epoch_seconds: 20,
        plan,
    }
}

fn synthetic_target() -> (tempfile::TempDir, std::path::PathBuf, std::path::PathBuf) {
    let temp = tempfile::tempdir().unwrap();
    let target = temp.path().join("fixture.txt");
    std::fs::write(&target, "fixture").unwrap();
    let vault = temp.path().join("vault");
    (temp, target, vault)
}

fn worker_output(input: &str, vault: &std::path::Path) -> String {
    let mut child = Command::new(env!("CARGO_BIN_EXE_wcleaner-elevated-worker"))
        .env("WCLEANER_BACKUP_VAULT", vault)
        .stdin(Stdio::piped())
        .stdout(Stdio::piped())
        .spawn()
        .unwrap();
    child
        .stdin
        .as_mut()
        .unwrap()
        .write_all(input.as_bytes())
        .unwrap();
    let output = child.wait_with_output().unwrap();
    String::from_utf8(output.stdout).unwrap()
}

#[test]
fn worker_rejects_shell_command_shapes() {
    let temp = tempfile::tempdir().unwrap();
    let output = worker_output(
        r#"{"operation":"shell","command":"cmd.exe /c whoami"}"#,
        &temp.path().join("vault"),
    );
    assert!(output.contains(r#""status":"rejected""#), "{output}");
}

#[test]
fn worker_requires_authenticated_ipc_for_a_valid_windows_tool_plan() {
    let temp = tempfile::tempdir().unwrap();
    let spec = wcleaner_core::windows_tools::WindowsToolLaunchSpec::for_tool("check-disk");
    let request = windows_tool_request(spec.clone(), spec);
    let input = serde_json::to_string(&request).unwrap() + "\n";
    let output = worker_output(&input, &temp.path().join("vault"));
    assert!(output.contains(r#""status":"rejected""#), "{output}");
    assert!(output.contains("authenticated IPC"), "{output}");
}

#[test]
fn worker_rejects_windows_tool_approval_for_another_module_or_scope() {
    let temp = tempfile::tempdir().unwrap();
    let spec = wcleaner_core::windows_tools::WindowsToolLaunchSpec::for_tool("check-disk");
    for (module, scope) in [
        (Module::DesktopUninstall, AccountScope::Machine),
        (Module::WindowsTools, AccountScope::CurrentUser),
    ] {
        let mut request = windows_tool_request(spec.clone(), spec.clone());
        request.plan.module = module;
        request.plan.account_scope = scope.clone();
        request.approval.account_scope = scope;
        request.approval.plan_fingerprint = request.plan.fingerprint();
        let input = serde_json::to_string(&request).unwrap() + "\n";
        let output = worker_output(&input, &temp.path().join("vault"));
        assert!(output.contains("TargetOutsidePlan"), "{output}");
    }
}

#[test]
fn worker_rejects_custom_windows_tool_ids_for_elevated_launch() {
    let temp = tempfile::tempdir().unwrap();
    let spec = wcleaner_core::windows_tools::WindowsToolLaunchSpec::for_tool("fixture-tool");
    let request = windows_tool_request(spec.clone(), spec);
    let input = serde_json::to_string(&request).unwrap() + "\n";
    let output = worker_output(&input, &temp.path().join("vault"));
    assert!(output.contains(r#""status":"rejected""#), "{output}");
    assert!(output.contains("TargetOutsidePlan"), "{output}");
}

#[test]
fn worker_requires_exactly_approved_windows_tool_options() {
    let temp = tempfile::tempdir().unwrap();
    let approved = wcleaner_core::windows_tools::WindowsToolLaunchSpec::for_tool("check-disk");
    let mut requested = approved.clone();
    requested.check_disk_volume = Some("D:".into());
    requested.check_disk_mode = wcleaner_core::windows_tools::CheckDiskMode::Repair;
    let request = windows_tool_request(approved, requested);
    let input = serde_json::to_string(&request).unwrap() + "\n";
    let output = worker_output(&input, &temp.path().join("vault"));
    assert!(output.contains(r#""status":"rejected""#), "{output}");
    assert!(output.contains("TargetOutsidePlan"), "{output}");
}

#[test]
fn worker_rejects_invalid_windows_tool_option_shape_even_when_identical_to_plan() {
    let temp = tempfile::tempdir().unwrap();
    let mut spec = wcleaner_core::windows_tools::WindowsToolLaunchSpec::for_tool("check-disk");
    spec.check_disk_volume = Some(r"D:\mount-point".into());
    spec.check_disk_mode = wcleaner_core::windows_tools::CheckDiskMode::Repair;
    let request = windows_tool_request(spec.clone(), spec);
    let input = serde_json::to_string(&request).unwrap() + "\n";
    let output = worker_output(&input, &temp.path().join("vault"));
    assert!(output.contains(r#""status":"rejected""#), "{output}");
    assert!(output.contains("TargetOutsidePlan"), "{output}");
}

#[test]
fn worker_rejects_unelevated_catalog_tools_in_typed_elevated_operation() {
    let temp = tempfile::tempdir().unwrap();
    let spec = wcleaner_core::windows_tools::WindowsToolLaunchSpec::for_tool("network-information");
    let request = windows_tool_request(spec.clone(), spec);
    let input = serde_json::to_string(&request).unwrap() + "\n";
    let output = worker_output(&input, &temp.path().join("vault"));
    assert!(output.contains(r#""status":"rejected""#), "{output}");
    assert!(output.contains("TargetOutsidePlan"), "{output}");
}

#[test]
fn worker_rejects_wrong_user_requests() {
    let (_temp, target, vault) = synthetic_target();
    let mut request = valid_request(&target);
    request.executing_user_sid = "S-1-5-other-user".into();
    let input = serde_json::to_string(&request).unwrap() + "\n";
    let output = worker_output(&input, &vault);
    assert!(output.contains(r#""status":"rejected""#), "{output}");
    assert!(
        target.exists(),
        "rejected request must not mutate the target"
    );
}

#[test]
fn worker_validates_typed_request_shape() {
    let (_temp, target, vault) = synthetic_target();
    let input = serde_json::to_string(&valid_request(&target)).unwrap() + "\n";
    let output = worker_output(&input, &vault);
    assert!(output.contains(r#""status":"completed""#), "{output}");
    assert!(
        !target.exists(),
        "approved synthetic file was not quarantined"
    );
    assert!(!output.contains("rejected"), "{output}");
}

#[test]
fn worker_rejects_process_close_when_pid_identity_differs() {
    let temp = tempfile::tempdir().unwrap();
    let plan = OperationPlan {
        id: "op-process-close".into(),
        module: Module::HunterMode,
        account_scope: AccountScope::CurrentUser,
        scan_intensity: Some(Safe),
        targets: vec![CleanupTarget::ProcessTermination {
            process_id: 1234,
            executable_path: "fixture.exe".into(),
            creation_filetime: 99,
        }],
        requested_by_sid: "S-1-5-user".into(),
        created_epoch_seconds: 10,
    };
    let request = PrivilegedRequest {
        approval: Approval {
            operation_id: plan.id.clone(),
            plan_fingerprint: plan.fingerprint(),
            account_scope: plan.account_scope.clone(),
            granted_by_sid: plan.requested_by_sid.clone(),
            expires_epoch_seconds: 100,
        },
        operation: PrivilegedOperation::TerminateProcess {
            operation_id: plan.id.clone(),
            process_id: 1235,
            expected_executable_path: "fixture.exe".into(),
            expected_creation_filetime: 99,
        },
        executing_user_sid: plan.requested_by_sid.clone(),
        now_epoch_seconds: 20,
        plan,
    };
    let input = serde_json::to_string(&request).unwrap() + "\n";
    let output = worker_output(&input, &temp.path().join("vault"));
    assert!(output.contains(r#""status":"rejected""#), "{output}");
}

#[test]
fn worker_treats_already_absent_batch_file_as_noop() {
    let temp = tempfile::tempdir().unwrap();
    let missing = temp.path().join("already-absent.txt");
    let vault = temp.path().join("vault");
    let input = serde_json::to_string(&valid_request(&missing)).unwrap() + "\n";
    let output = worker_output(&input, &vault);
    assert!(output.contains(r#""status":"completed""#), "{output}");
    assert!(output.contains("already_absent"), "{output}");
    assert!(!missing.exists(), "missing target must not be created");
}

#[test]
fn worker_treats_already_absent_registry_key_as_noop() {
    let temp = tempfile::tempdir().unwrap();
    let input = serde_json::to_string(&missing_registry_request()).unwrap() + "\n";
    let output = worker_output(&input, &temp.path().join("vault"));
    assert!(output.contains(r#""status":"completed""#), "{output}");
    assert!(output.contains("already_absent"), "{output}");
}

#[test]
fn worker_treats_already_absent_individual_registry_key_as_noop() {
    let temp = tempfile::tempdir().unwrap();
    let mut request = missing_registry_request();
    request.operation = PrivilegedOperation::DeleteRegistryKey {
        operation_id: request.plan.id.clone(),
        key_path: r"HKCU\Software\WCleanerMissingFixtureForIdempotence".into(),
        view: RegistryView::X64,
    };
    let input = serde_json::to_string(&request).unwrap() + "\n";
    let output = worker_output(&input, &temp.path().join("vault"));
    assert!(output.contains(r#""status":"completed""#), "{output}");
    assert!(output.contains("already_absent"), "{output}");
}

fn wait_for_port(secret_path: &std::path::Path) -> u16 {
    for _ in 0..80 {
        if let Ok(contents) = std::fs::read_to_string(secret_path)
            && let Some(port) = contents.lines().nth(1).and_then(|line| line.parse().ok())
        {
            return port;
        }
        std::thread::sleep(std::time::Duration::from_millis(25));
    }
    panic!("worker did not publish an IPC port");
}

fn spawn_ipc_worker(
    secret_path: &std::path::Path,
    secret: &str,
    vault: &std::path::Path,
) -> std::process::Child {
    std::fs::write(secret_path, format!("{secret}\n")).unwrap();
    Command::new(env!("CARGO_BIN_EXE_wcleaner-elevated-worker"))
        .env("WCLEANER_BACKUP_VAULT", vault)
        .args(["--ipc", &secret_path.to_string_lossy()])
        .stdout(Stdio::null())
        .stderr(Stdio::null())
        .spawn()
        .unwrap()
}

fn connect_authenticated(
    port: u16,
    secret: &str,
    operation_id: &str,
) -> (std::net::TcpStream, std::io::BufReader<std::net::TcpStream>) {
    let mut stream = std::net::TcpStream::connect((std::net::Ipv4Addr::LOCALHOST, port)).unwrap();
    let hello = wcleaner_core::PrivilegedSessionHello {
        protocol_version: wcleaner_core::PRIVILEGED_IPC_PROTOCOL_VERSION,
        operation_id: operation_id.into(),
        session_secret: secret.into(),
    };
    stream
        .write_all((serde_json::to_string(&hello).unwrap() + "\n").as_bytes())
        .unwrap();
    stream.flush().unwrap();
    let reader = std::io::BufReader::new(stream.try_clone().unwrap());
    (stream, reader)
}

#[test]
fn ipc_rejects_wrong_session_secret() {
    let temp = tempfile::tempdir().unwrap();
    let secret_path = temp.path().join("session.secret");
    let secret = "correct-secret-012345678901234567890123456789";
    let mut child = spawn_ipc_worker(&secret_path, secret, &temp.path().join("vault"));
    let port = wait_for_port(&secret_path);
    let (mut stream, mut reader) = connect_authenticated(port, "wrong-secret", "op-1");
    let mut line = String::new();
    std::io::BufRead::read_line(&mut reader, &mut line).unwrap();
    assert!(line.contains("rejected"), "{line}");
    stream.flush().unwrap();
    let _ = child.kill();
    let _ = child.wait();
}

#[test]
fn ipc_authenticates_and_binds_one_operation() {
    let temp = tempfile::tempdir().unwrap();
    let target = temp.path().join("fixture.txt");
    std::fs::write(&target, "fixture").unwrap();
    let secret_path = temp.path().join("session.secret");
    let secret = "correct-secret-012345678901234567890123456789";
    let mut child = spawn_ipc_worker(&secret_path, secret, &temp.path().join("vault"));
    let port = wait_for_port(&secret_path);
    let (mut stream, mut reader) = connect_authenticated(port, secret, "op-1");
    let mut line = String::new();
    std::io::BufRead::read_line(&mut reader, &mut line).unwrap();
    assert!(line.contains("ready"), "{line}");

    let request = valid_request(&target);
    stream
        .write_all((serde_json::to_string(&request).unwrap() + "\n").as_bytes())
        .unwrap();
    stream.flush().unwrap();
    line.clear();
    std::io::BufRead::read_line(&mut reader, &mut line).unwrap();
    assert!(line.contains("completed"), "{line}");
    assert!(
        !target.exists(),
        "approved synthetic file was not quarantined"
    );

    let mut wrong_operation = valid_request(&target);
    wrong_operation.operation = PrivilegedOperation::DeleteApprovedTargets {
        operation_id: "op-other".into(),
    };
    stream
        .write_all((serde_json::to_string(&wrong_operation).unwrap() + "\n").as_bytes())
        .unwrap();
    stream.flush().unwrap();
    line.clear();
    std::io::BufRead::read_line(&mut reader, &mut line).unwrap();
    assert!(
        line.contains("outside this authenticated session"),
        "{line}"
    );

    drop(reader);
    drop(stream);
    let _ = child.kill();
    let _ = child.wait();
}

#[test]
fn worker_wires_typed_startup_state_operation_without_mutating_missing_entry() {
    let temp = tempfile::tempdir().unwrap();
    let plan = OperationPlan {
        id: "op-startup-missing".into(),
        module: Module::Autoruns,
        account_scope: AccountScope::CurrentUser,
        scan_intensity: Some(Safe),
        targets: vec![CleanupTarget::StartupEntry {
            startup_id: "definitely-missing-startup".into(),
            name: "MissingFixture".into(),
            command: r"C:\Fixture\missing.exe".into(),
            source: r"HKCU\Software\Microsoft\Windows\CurrentVersion\Run".into(),
            registry_view: RegistryView::X64,
            enabled: false,
        }],
        requested_by_sid: "S-1-5-user".into(),
        created_epoch_seconds: 10,
    };
    let request = PrivilegedRequest {
        approval: Approval {
            operation_id: plan.id.clone(),
            plan_fingerprint: plan.fingerprint(),
            account_scope: plan.account_scope.clone(),
            granted_by_sid: plan.requested_by_sid.clone(),
            expires_epoch_seconds: 100,
        },
        operation: PrivilegedOperation::SetStartupEntryEnabled {
            operation_id: plan.id.clone(),
            startup_id: "definitely-missing-startup".into(),
            name: "MissingFixture".into(),
            command: r"C:\Fixture\missing.exe".into(),
            source: r"HKCU\Software\Microsoft\Windows\CurrentVersion\Run".into(),
            registry_view: RegistryView::X64,
            enabled: false,
        },
        executing_user_sid: plan.requested_by_sid.clone(),
        now_epoch_seconds: 20,
        plan,
    };
    let input = serde_json::to_string(&request).unwrap() + "\n";
    let output = worker_output(&input, &temp.path().join("vault"));
    assert!(output.contains(r#""status":"failed""#), "{output}");
    assert!(
        output.contains("exactly one registry entry"),
        "missing startup identity must fail before mutation: {output}"
    );
}

#[test]
fn worker_wires_typed_startup_removal_without_mutating_missing_entry() {
    let temp = tempfile::tempdir().unwrap();
    let plan = OperationPlan {
        id: "op-startup-remove-missing".into(),
        module: Module::Autoruns,
        account_scope: AccountScope::CurrentUser,
        scan_intensity: Some(Safe),
        targets: vec![CleanupTarget::StartupEntryRemoval {
            startup_id: "definitely-missing-startup".into(),
            name: "MissingFixture".into(),
            command: r"C:\Fixture\missing.exe".into(),
            source: r"HKCU\Software\Microsoft\Windows\CurrentVersion\Run".into(),
            registry_view: RegistryView::X64,
            expected_enabled: true,
        }],
        requested_by_sid: "S-1-5-user".into(),
        created_epoch_seconds: 10,
    };
    let request = PrivilegedRequest {
        approval: Approval {
            operation_id: plan.id.clone(),
            plan_fingerprint: plan.fingerprint(),
            account_scope: plan.account_scope.clone(),
            granted_by_sid: plan.requested_by_sid.clone(),
            expires_epoch_seconds: 100,
        },
        operation: PrivilegedOperation::RemoveStartupEntry {
            operation_id: plan.id.clone(),
            startup_id: "definitely-missing-startup".into(),
            name: "MissingFixture".into(),
            command: r"C:\Fixture\missing.exe".into(),
            source: r"HKCU\Software\Microsoft\Windows\CurrentVersion\Run".into(),
            registry_view: RegistryView::X64,
            expected_enabled: true,
        },
        executing_user_sid: plan.requested_by_sid.clone(),
        now_epoch_seconds: 20,
        plan,
    };
    let input = serde_json::to_string(&request).unwrap() + "\n";
    let output = worker_output(&input, &temp.path().join("vault"));
    assert!(output.contains(r#""status":"failed""#), "{output}");
    assert!(
        output.contains("exactly one registry entry"),
        "missing startup identity must fail before mutation: {output}"
    );
}

#[test]
fn worker_wires_typed_startup_folder_removal_without_mutating_missing_entry() {
    let temp = tempfile::tempdir().unwrap();
    let plan = OperationPlan {
        id: "op-startup-folder-remove-missing".into(),
        module: Module::Autoruns,
        account_scope: AccountScope::CurrentUser,
        scan_intensity: Some(Safe),
        targets: vec![CleanupTarget::StartupFolderEntryRemoval {
            startup_id: "definitely-missing-startup-folder".into(),
            name: "MissingFixture".into(),
            command: r"C:\FixtureStartup\MissingFixture.lnk".into(),
            source: r"startup-folder:C:\FixtureStartup".into(),
            expected_enabled: true,
        }],
        requested_by_sid: "S-1-5-user".into(),
        created_epoch_seconds: 10,
    };
    let request = PrivilegedRequest {
        approval: Approval {
            operation_id: plan.id.clone(),
            plan_fingerprint: plan.fingerprint(),
            account_scope: plan.account_scope.clone(),
            granted_by_sid: plan.requested_by_sid.clone(),
            expires_epoch_seconds: 100,
        },
        operation: PrivilegedOperation::RemoveStartupFolderEntry {
            operation_id: plan.id.clone(),
            startup_id: "definitely-missing-startup-folder".into(),
            name: "MissingFixture".into(),
            command: r"C:\FixtureStartup\MissingFixture.lnk".into(),
            source: r"startup-folder:C:\FixtureStartup".into(),
            expected_enabled: true,
        },
        executing_user_sid: plan.requested_by_sid.clone(),
        now_epoch_seconds: 20,
        plan,
    };
    let input = serde_json::to_string(&request).unwrap() + "\n";
    let output = worker_output(&input, &temp.path().join("vault"));
    assert!(output.contains(r#""status":"failed""#), "{output}");
    assert!(
        output.contains("exactly one startup-folder entry"),
        "missing startup-folder identity must fail before mutation: {output}"
    );
}

#[test]
fn worker_rejects_startup_addition_outside_run_keys_before_mutation() {
    let temp = tempfile::tempdir().unwrap();
    let source = r"HKCU\Software\WCleanerNotAStartupKey";
    let plan = OperationPlan {
        id: "op-startup-add-invalid".into(),
        module: Module::Autoruns,
        account_scope: AccountScope::CurrentUser,
        scan_intensity: Some(Safe),
        targets: vec![CleanupTarget::StartupEntryAddition {
            name: "MissingFixture".into(),
            command: r"C:\Fixture\missing.exe".into(),
            source: source.into(),
            registry_view: RegistryView::X64,
        }],
        requested_by_sid: "S-1-5-user".into(),
        created_epoch_seconds: 10,
    };
    let request = PrivilegedRequest {
        approval: Approval {
            operation_id: plan.id.clone(),
            plan_fingerprint: plan.fingerprint(),
            account_scope: plan.account_scope.clone(),
            granted_by_sid: plan.requested_by_sid.clone(),
            expires_epoch_seconds: 100,
        },
        operation: PrivilegedOperation::AddStartupEntry {
            operation_id: plan.id.clone(),
            name: "MissingFixture".into(),
            command: r"C:\Fixture\missing.exe".into(),
            source: source.into(),
            registry_view: RegistryView::X64,
        },
        executing_user_sid: plan.requested_by_sid.clone(),
        now_epoch_seconds: 20,
        plan,
    };
    let input = serde_json::to_string(&request).unwrap() + "\n";
    let output = worker_output(&input, &temp.path().join("vault"));
    assert!(output.contains(r#""status":"failed""#), "{output}");
    assert!(output.contains("limited to HKLM/HKCU Run"), "{output}");
}

#[test]
fn worker_rejects_forced_msi_removal_for_missing_product_before_execution() {
    let temp = tempfile::tempdir().unwrap();
    let plan = OperationPlan {
        id: "op-forced-msi-missing".into(),
        module: Module::DesktopUninstall,
        account_scope: AccountScope::Machine,
        scan_intensity: Some(Safe),
        targets: vec![CleanupTarget::InstallEntry {
            stable_id: "definitely-missing-msi-product".into(),
            expected_identity_sha256: "missing-identity".into(),
        }],
        requested_by_sid: "S-1-5-user".into(),
        created_epoch_seconds: 10,
    };
    let request = PrivilegedRequest {
        approval: Approval {
            operation_id: plan.id.clone(),
            plan_fingerprint: plan.fingerprint(),
            account_scope: plan.account_scope.clone(),
            granted_by_sid: plan.requested_by_sid.clone(),
            expires_epoch_seconds: 100,
        },
        operation: PrivilegedOperation::RunForcedMsiUninstaller {
            operation_id: plan.id.clone(),
            stable_id: "definitely-missing-msi-product".into(),
        },
        executing_user_sid: plan.requested_by_sid.clone(),
        now_epoch_seconds: 20,
        plan,
    };
    let input = serde_json::to_string(&request).unwrap() + "\n";
    let output = worker_output(&input, &temp.path().join("vault"));
    assert!(output.contains(r#""status":"failed""#), "{output}");
    assert!(
        output.contains("changed or disappeared") || output.contains("missing or ambiguous"),
        "missing forced-MSI identity must fail before execution: {output}"
    );
}

#[test]
fn worker_rejects_browser_cleanup_for_missing_profile_before_mutation() {
    let temp = tempfile::tempdir().unwrap();
    let plan = OperationPlan {
        id: "op-browser-clean-missing".into(),
        module: Module::BrowserHistory,
        account_scope: AccountScope::CurrentUser,
        scan_intensity: Some(Safe),
        targets: vec![CleanupTarget::BrowserProfileCategoryCleanup {
            browser: "Edge".into(),
            profile_id: "definitely-missing-profile".into(),
            profile_root: r"C:\Fixture\MissingProfile".into(),
            category: "cache".into(),
            expected_paths: Vec::new(),
        }],
        requested_by_sid: "S-1-5-user".into(),
        created_epoch_seconds: 10,
    };
    let request = PrivilegedRequest {
        approval: Approval {
            operation_id: plan.id.clone(),
            plan_fingerprint: plan.fingerprint(),
            account_scope: plan.account_scope.clone(),
            granted_by_sid: plan.requested_by_sid.clone(),
            expires_epoch_seconds: 100,
        },
        operation: PrivilegedOperation::CleanBrowserProfileCategory {
            operation_id: plan.id.clone(),
            browser: "Edge".into(),
            profile_id: "definitely-missing-profile".into(),
            profile_root: r"C:\Fixture\MissingProfile".into(),
            category: "cache".into(),
            expected_paths: Vec::new(),
        },
        executing_user_sid: plan.requested_by_sid.clone(),
        now_epoch_seconds: 20,
        plan,
    };
    let input = serde_json::to_string(&request).unwrap() + "\n";
    let output = worker_output(&input, &temp.path().join("vault"));
    assert!(output.contains(r#""status":"failed""#), "{output}");
    assert!(
        output.contains("exactly one profile"),
        "missing browser profile identity must fail before mutation: {output}"
    );
}

#[test]
fn worker_rejects_secure_erasure_of_windows_paths_before_mutation() {
    let temp = tempfile::tempdir().unwrap();
    let plan = OperationPlan {
        id: "op-secure-erase-windows".into(),
        module: Module::PermanentErasure,
        account_scope: AccountScope::Machine,
        scan_intensity: Some(Safe),
        targets: vec![CleanupTarget::SecureErasure {
            path: r"C:\Windows\wcleaner-fixture-must-not-delete".into(),
            passes: 1,
            allow_user_data: false,
            expected_fingerprint: "fingerprint".into(),
        }],
        requested_by_sid: "S-1-5-user".into(),
        created_epoch_seconds: 10,
    };
    let request = PrivilegedRequest {
        approval: Approval {
            operation_id: plan.id.clone(),
            plan_fingerprint: plan.fingerprint(),
            account_scope: plan.account_scope.clone(),
            granted_by_sid: plan.requested_by_sid.clone(),
            expires_epoch_seconds: 100,
        },
        operation: PrivilegedOperation::SecurelyDeletePath {
            operation_id: plan.id.clone(),
            path: r"C:\Windows\wcleaner-fixture-must-not-delete".into(),
            passes: 1,
            allow_user_data: false,
            expected_fingerprint: "fingerprint".into(),
        },
        executing_user_sid: plan.requested_by_sid.clone(),
        now_epoch_seconds: 20,
        plan,
    };
    let input = serde_json::to_string(&request).unwrap() + "\n";
    let output = worker_output(&input, &temp.path().join("vault"));
    assert!(output.contains(r#""status":"failed""#), "{output}");
    assert!(
        output.contains("Windows system paths is forbidden"),
        "Windows-path erasure must fail before mutation: {output}"
    );
}

#[test]
fn worker_rejects_file_target_type_changes_before_batch_mutation() {
    let temp = tempfile::tempdir().unwrap();
    let target = temp.path().join("fixture.txt");
    std::fs::write(&target, "survives").unwrap();
    let plan = OperationPlan {
        id: "op-file-type-changed".into(),
        module: Module::JunkFiles,
        account_scope: AccountScope::CurrentUser,
        scan_intensity: Some(Safe),
        targets: vec![CleanupTarget::Directory {
            path: target.display().to_string(),
        }],
        requested_by_sid: "S-1-5-user".into(),
        created_epoch_seconds: 10,
    };
    let request = PrivilegedRequest {
        approval: Approval {
            operation_id: plan.id.clone(),
            plan_fingerprint: plan.fingerprint(),
            account_scope: plan.account_scope.clone(),
            granted_by_sid: plan.requested_by_sid.clone(),
            expires_epoch_seconds: 100,
        },
        operation: PrivilegedOperation::DeleteApprovedTargets {
            operation_id: plan.id.clone(),
        },
        executing_user_sid: plan.requested_by_sid.clone(),
        now_epoch_seconds: 20,
        plan,
    };
    let input = serde_json::to_string(&request).unwrap() + "\n";
    let output = worker_output(&input, &temp.path().join("vault"));
    assert!(output.contains(r#""status":"failed""#), "{output}");
    assert!(output.contains("type changed since approval"), "{output}");
    assert_eq!(std::fs::read(&target).unwrap(), b"survives");
}

#[test]
fn worker_rejects_secure_erasure_when_target_content_changes() {
    let temp = tempfile::tempdir().unwrap();
    let target = temp.path().join("erase.txt");
    std::fs::write(&target, b"before").unwrap();
    let preview = wcleaner_backup::inspect_secure_erasure_target(&target, 1, false).unwrap();
    std::fs::write(&target, b"changed-after-review").unwrap();
    let plan = OperationPlan {
        id: "op-secure-erasure-changed".into(),
        module: Module::PermanentErasure,
        account_scope: AccountScope::CurrentUser,
        scan_intensity: Some(Safe),
        targets: vec![CleanupTarget::SecureErasure {
            path: target.display().to_string(),
            passes: 1,
            allow_user_data: false,
            expected_fingerprint: preview.fingerprint.clone(),
        }],
        requested_by_sid: "S-1-5-user".into(),
        created_epoch_seconds: 10,
    };
    let request = PrivilegedRequest {
        approval: Approval {
            operation_id: plan.id.clone(),
            plan_fingerprint: plan.fingerprint(),
            account_scope: plan.account_scope.clone(),
            granted_by_sid: plan.requested_by_sid.clone(),
            expires_epoch_seconds: 100,
        },
        operation: PrivilegedOperation::SecurelyDeletePath {
            operation_id: plan.id.clone(),
            path: target.display().to_string(),
            passes: 1,
            allow_user_data: false,
            expected_fingerprint: preview.fingerprint,
        },
        executing_user_sid: plan.requested_by_sid.clone(),
        now_epoch_seconds: 20,
        plan,
    };
    let input = serde_json::to_string(&request).unwrap() + "\n";
    let output = worker_output(&input, &temp.path().join("vault"));
    assert!(output.contains(r#""status":"failed""#), "{output}");
    assert!(output.contains("changed since approval"), "{output}");
    assert_eq!(std::fs::read(&target).unwrap(), b"changed-after-review");
}
