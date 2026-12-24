#![cfg(windows)]

use std::io::Write;

#[path = "support/ipc.rs"]
mod ipc;
use std::process::{Command, Stdio};
use wcleaner_core::{
    AccountScope, Approval, CleanupTarget, Module, OperationPlan, PrivilegedOperation,
    PrivilegedRequest, RegistryView, ScanIntensity::Safe,
};
use wcleaner_windows::{
    DesktopInstallDiscoveryFixture, DesktopInstallSourceRecord, MsiEnumerationIssue,
    MsiEnumerationUserScope, MsiInstallContext,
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
        requested_by_sid: ipc::current_user_sid(),
        created_epoch_seconds: ipc::now_epoch_seconds(),
    };
    PrivilegedRequest {
        approval: Approval {
            operation_id: plan.id.clone(),
            plan_fingerprint: plan.fingerprint(),
            account_scope: plan.account_scope.clone(),
            granted_by_sid: plan.requested_by_sid.clone(),
            expires_epoch_seconds: ipc::now_epoch_seconds() + 300,
        },
        operation: PrivilegedOperation::DeleteApprovedTargets {
            operation_id: plan.id.clone(),
        },
        executing_user_sid: plan.requested_by_sid.clone(),
        now_epoch_seconds: ipc::now_epoch_seconds(),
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
        requested_by_sid: ipc::current_user_sid(),
        created_epoch_seconds: ipc::now_epoch_seconds(),
    };
    PrivilegedRequest {
        approval: Approval {
            operation_id: plan.id.clone(),
            plan_fingerprint: plan.fingerprint(),
            account_scope: plan.account_scope.clone(),
            granted_by_sid: plan.requested_by_sid.clone(),
            expires_epoch_seconds: ipc::now_epoch_seconds() + 300,
        },
        operation: PrivilegedOperation::LaunchWindowsTool {
            operation_id: plan.id.clone(),
            spec: operation_spec,
        },
        executing_user_sid: plan.requested_by_sid.clone(),
        now_epoch_seconds: ipc::now_epoch_seconds(),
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
        requested_by_sid: ipc::current_user_sid(),
        created_epoch_seconds: ipc::now_epoch_seconds(),
    };
    PrivilegedRequest {
        approval: Approval {
            operation_id: plan.id.clone(),
            plan_fingerprint: plan.fingerprint(),
            account_scope: plan.account_scope.clone(),
            granted_by_sid: plan.requested_by_sid.clone(),
            expires_epoch_seconds: ipc::now_epoch_seconds() + 300,
        },
        operation: PrivilegedOperation::DeleteApprovedTargets {
            operation_id: plan.id.clone(),
        },
        executing_user_sid: plan.requested_by_sid.clone(),
        now_epoch_seconds: ipc::now_epoch_seconds(),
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
    ipc::worker_output(input, vault, &[])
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
fn worker_rejects_unauthenticated_stdio_for_typed_operations() {
    let (_temp, target, vault) = synthetic_target();
    let input = serde_json::to_string(&valid_request(&target)).unwrap() + "\n";
    let mut child = Command::new(env!("CARGO_BIN_EXE_wcleaner-elevated-worker"))
        .env("WCLEANER_BACKUP_VAULT", &vault)
        .stdin(Stdio::piped())
        .stdout(Stdio::piped())
        .stderr(Stdio::piped())
        .spawn()
        .unwrap();
    if let Some(mut stdin) = child.stdin.take() {
        let _ = stdin.write_all(input.as_bytes());
    }
    let output = child.wait_with_output().unwrap();
    assert!(
        !output.status.success(),
        "unauthenticated stdio worker unexpectedly succeeded: {}",
        String::from_utf8_lossy(&output.stdout)
    );
    assert!(
        String::from_utf8_lossy(&output.stderr).contains("--ipc"),
        "worker did not require authenticated IPC: {}",
        String::from_utf8_lossy(&output.stderr)
    );
    assert!(
        target.exists(),
        "unauthenticated worker input must not mutate the target"
    );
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
    let request = valid_request(&target);
    let mut wrong_user = request.clone();
    wrong_user.executing_user_sid = "S-1-5-21-1000000001-1000000002-1000000003-9999".into();

    let secret_path = vault
        .parent()
        .expect("synthetic vault must have a parent")
        .join("wrong-user-session.secret");
    let secret = "correct-secret-012345678901234567890123456789";
    let _worker = ipc::WorkerProcess::spawn(&secret_path, secret, &vault, &[]);
    let port = ipc::wait_for_port(&secret_path);
    let (mut stream, mut reader, hello_line) = ipc::connect_authenticated(
        port,
        secret,
        &request.plan.id,
        &request.plan.fingerprint(),
        &ipc::current_user_sid(),
    );
    assert!(hello_line.contains("ready"), "{hello_line}");
    stream
        .write_all((serde_json::to_string(&wrong_user).unwrap() + "\n").as_bytes())
        .unwrap();
    stream.flush().unwrap();
    let mut output = String::new();
    std::io::BufRead::read_line(&mut reader, &mut output).unwrap();

    assert!(output.contains(r#""status":"rejected""#), "{output}");
    assert!(
        output.contains("outside this authenticated session") || output.contains("WrongUser"),
        "wrong-user request was not explicitly rejected: {output}"
    );
    assert!(
        target.exists(),
        "rejected request must not mutate the target"
    );
}

#[test]
fn worker_rejects_expired_approval_using_worker_clock() {
    let (_temp, target, vault) = synthetic_target();
    let mut request = valid_request(&target);
    request.approval.expires_epoch_seconds = 1;
    request.now_epoch_seconds = 0;
    let input = serde_json::to_string(&request).unwrap() + "\n";
    let output = worker_output(&input, &vault);
    assert!(output.contains(r#""status":"rejected""#), "{output}");
    assert!(
        output.contains("execution-time validation") && output.contains("Expired"),
        "expired approval was not rejected by the worker clock: {output}"
    );
    assert!(
        target.exists(),
        "expired approval must not mutate the target"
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
        requested_by_sid: ipc::current_user_sid(),
        created_epoch_seconds: ipc::now_epoch_seconds(),
    };
    let request = PrivilegedRequest {
        approval: Approval {
            operation_id: plan.id.clone(),
            plan_fingerprint: plan.fingerprint(),
            account_scope: plan.account_scope.clone(),
            granted_by_sid: plan.requested_by_sid.clone(),
            expires_epoch_seconds: ipc::now_epoch_seconds() + 300,
        },
        operation: PrivilegedOperation::TerminateProcess {
            operation_id: plan.id.clone(),
            process_id: 1235,
            expected_executable_path: "fixture.exe".into(),
            expected_creation_filetime: 99,
        },
        executing_user_sid: plan.requested_by_sid.clone(),
        now_epoch_seconds: ipc::now_epoch_seconds(),
        plan,
    };
    let input = serde_json::to_string(&request).unwrap() + "\n";
    let output = worker_output(&input, &temp.path().join("vault"));
    assert!(output.contains(r#""status":"rejected""#), "{output}");
}

fn spawn_synthetic_sleep_process() -> std::process::Child {
    Command::new(r"C:\Windows\System32\WindowsPowerShell\v1.0\powershell.exe")
        .args([
            "-NoProfile",
            "-NonInteractive",
            "-Command",
            "Start-Sleep -Seconds 30",
        ])
        .spawn()
        .unwrap()
}

fn wait_for_process_identity(process_id: u32) -> wcleaner_windows::ProcessIdentity {
    for _ in 0..50 {
        if let Some(identity) = wcleaner_windows::process_identity(process_id) {
            return identity;
        }
        std::thread::sleep(std::time::Duration::from_millis(20));
    }
    panic!("synthetic process identity unavailable");
}

#[test]
fn worker_rejects_process_close_when_target_already_exited() {
    let temp = tempfile::tempdir().unwrap();
    let mut child = spawn_synthetic_sleep_process();
    let process_id = child.id();
    let identity = wait_for_process_identity(process_id);
    child.kill().unwrap();
    child.wait().unwrap();

    let plan = OperationPlan {
        id: "op-process-close-already-exited".into(),
        module: Module::HunterMode,
        account_scope: AccountScope::CurrentUser,
        scan_intensity: Some(Safe),
        targets: vec![CleanupTarget::ProcessTermination {
            process_id,
            executable_path: identity.executable_path.clone(),
            creation_filetime: identity.creation_filetime,
        }],
        requested_by_sid: ipc::current_user_sid(),
        created_epoch_seconds: ipc::now_epoch_seconds(),
    };
    let request = PrivilegedRequest {
        approval: Approval {
            operation_id: plan.id.clone(),
            plan_fingerprint: plan.fingerprint(),
            account_scope: plan.account_scope.clone(),
            granted_by_sid: plan.requested_by_sid.clone(),
            expires_epoch_seconds: ipc::now_epoch_seconds() + 300,
        },
        operation: PrivilegedOperation::TerminateProcess {
            operation_id: plan.id.clone(),
            process_id,
            expected_executable_path: identity.executable_path.clone(),
            expected_creation_filetime: identity.creation_filetime,
        },
        executing_user_sid: plan.requested_by_sid.clone(),
        now_epoch_seconds: ipc::now_epoch_seconds(),
        plan,
    };
    let input = serde_json::to_string(&request).unwrap() + "\n";
    let output = worker_output(&input, &temp.path().join("vault"));
    assert!(output.contains(r#""status":"failed""#), "{output}");
    assert!(
        output.contains("termination target already exited before execution"),
        "{output}"
    );
    assert!(
        !output.contains(r#""status":"completed""#),
        "an already-exited process must never be reported as a successful close: {output}"
    );
}

#[test]
#[ignore = "terminates a synthetic child process through the typed worker; run explicitly"]
fn worker_completes_process_close_for_exact_synthetic_identity() {
    let temp = tempfile::tempdir().unwrap();
    let mut child = spawn_synthetic_sleep_process();
    let process_id = child.id();
    let identity = wait_for_process_identity(process_id);

    let plan = OperationPlan {
        id: "op-process-close-exact-identity".into(),
        module: Module::HunterMode,
        account_scope: AccountScope::CurrentUser,
        scan_intensity: Some(Safe),
        targets: vec![CleanupTarget::ProcessTermination {
            process_id,
            executable_path: identity.executable_path.clone(),
            creation_filetime: identity.creation_filetime,
        }],
        requested_by_sid: ipc::current_user_sid(),
        created_epoch_seconds: ipc::now_epoch_seconds(),
    };
    let request = PrivilegedRequest {
        approval: Approval {
            operation_id: plan.id.clone(),
            plan_fingerprint: plan.fingerprint(),
            account_scope: plan.account_scope.clone(),
            granted_by_sid: plan.requested_by_sid.clone(),
            expires_epoch_seconds: ipc::now_epoch_seconds() + 300,
        },
        operation: PrivilegedOperation::TerminateProcess {
            operation_id: plan.id.clone(),
            process_id,
            expected_executable_path: identity.executable_path.clone(),
            expected_creation_filetime: identity.creation_filetime,
        },
        executing_user_sid: plan.requested_by_sid.clone(),
        now_epoch_seconds: ipc::now_epoch_seconds(),
        plan,
    };
    let input = serde_json::to_string(&request).unwrap() + "\n";
    let output = worker_output(&input, &temp.path().join("vault"));
    assert!(output.contains(r#""status":"completed""#), "{output}");
    assert!(
        output.contains(r#""process_termination":"Terminated""#),
        "{output}"
    );

    let mut exited = false;
    for _ in 0..50 {
        if child.try_wait().unwrap().is_some() {
            exited = true;
            break;
        }
        std::thread::sleep(std::time::Duration::from_millis(50));
    }
    if !exited {
        let _ = child.kill();
        let _ = child.wait();
        panic!("synthetic process survived a completed worker termination");
    }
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

#[test]
fn ipc_rejects_wrong_session_secret() {
    let temp = tempfile::tempdir().unwrap();
    let secret_path = temp.path().join("session.secret");
    let secret = "correct-secret-012345678901234567890123456789";
    let _worker = ipc::WorkerProcess::spawn(&secret_path, secret, &temp.path().join("vault"), &[]);
    let port = ipc::wait_for_port(&secret_path);
    let fingerprint = "0".repeat(64);
    let (_stream, _reader, line) = ipc::connect_authenticated(
        port,
        "wrong-secret",
        "op-1",
        &fingerprint,
        &ipc::current_user_sid(),
    );
    assert!(line.contains("rejected"), "{line}");
}

#[test]
fn ipc_rejects_a_wrong_user_session_hello() {
    let temp = tempfile::tempdir().unwrap();
    let secret_path = temp.path().join("session.secret");
    let secret = "correct-secret-012345678901234567890123456789";
    let _worker = ipc::WorkerProcess::spawn(&secret_path, secret, &temp.path().join("vault"), &[]);
    let port = ipc::wait_for_port(&secret_path);
    let fingerprint = "0".repeat(64);
    let (_stream, _reader, line) = ipc::connect_authenticated(
        port,
        secret,
        "op-1",
        &fingerprint,
        "S-1-5-21-1000000001-1000000002-1000000003-9999",
    );
    assert!(line.contains("rejected"), "{line}");
    assert!(line.contains("authentication failed"), "{line}");
}

#[test]
fn ipc_authenticates_and_binds_one_operation() {
    let temp = tempfile::tempdir().unwrap();
    let target = temp.path().join("fixture.txt");
    std::fs::write(&target, "fixture").unwrap();
    let request = valid_request(&target);
    let secret_path = temp.path().join("session.secret");
    let secret = "correct-secret-012345678901234567890123456789";
    let _worker = ipc::WorkerProcess::spawn(&secret_path, secret, &temp.path().join("vault"), &[]);
    let port = ipc::wait_for_port(&secret_path);
    let (mut stream, mut reader, hello_line) = ipc::connect_authenticated(
        port,
        secret,
        &request.plan.id,
        &request.plan.fingerprint(),
        &ipc::current_user_sid(),
    );
    assert!(hello_line.contains("ready"), "{hello_line}");

    stream
        .write_all((serde_json::to_string(&request).unwrap() + "\n").as_bytes())
        .unwrap();
    stream.flush().unwrap();
    let mut line = String::new();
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
}

#[test]
fn ipc_rejects_a_rebound_plan_even_with_a_recomputed_approval() {
    let temp = tempfile::tempdir().unwrap();
    let approved_target = temp.path().join("approved.txt");
    let replacement_target = temp.path().join("replacement.txt");
    std::fs::write(&approved_target, "approved").unwrap();
    std::fs::write(&replacement_target, "replacement").unwrap();
    let original = valid_request(&approved_target);
    let mut rebound = valid_request(&replacement_target);
    rebound.approval.plan_fingerprint = rebound.plan.fingerprint();

    let secret_path = temp.path().join("session.secret");
    let secret = "correct-secret-012345678901234567890123456789";
    let _worker = ipc::WorkerProcess::spawn(&secret_path, secret, &temp.path().join("vault"), &[]);
    let port = ipc::wait_for_port(&secret_path);
    let (mut stream, mut reader, hello_line) = ipc::connect_authenticated(
        port,
        secret,
        &original.plan.id,
        &original.plan.fingerprint(),
        &ipc::current_user_sid(),
    );
    assert!(hello_line.contains("ready"), "{hello_line}");

    stream
        .write_all((serde_json::to_string(&rebound).unwrap() + "\n").as_bytes())
        .unwrap();
    stream.flush().unwrap();
    let mut line = String::new();
    std::io::BufRead::read_line(&mut reader, &mut line).unwrap();
    assert!(
        line.contains("outside this authenticated session"),
        "{line}"
    );
    assert_eq!(std::fs::read(&approved_target).unwrap(), b"approved");
    assert_eq!(std::fs::read(&replacement_target).unwrap(), b"replacement");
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
        requested_by_sid: ipc::current_user_sid(),
        created_epoch_seconds: ipc::now_epoch_seconds(),
    };
    let request = PrivilegedRequest {
        approval: Approval {
            operation_id: plan.id.clone(),
            plan_fingerprint: plan.fingerprint(),
            account_scope: plan.account_scope.clone(),
            granted_by_sid: plan.requested_by_sid.clone(),
            expires_epoch_seconds: ipc::now_epoch_seconds() + 300,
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
        now_epoch_seconds: ipc::now_epoch_seconds(),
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
        requested_by_sid: ipc::current_user_sid(),
        created_epoch_seconds: ipc::now_epoch_seconds(),
    };
    let request = PrivilegedRequest {
        approval: Approval {
            operation_id: plan.id.clone(),
            plan_fingerprint: plan.fingerprint(),
            account_scope: plan.account_scope.clone(),
            granted_by_sid: plan.requested_by_sid.clone(),
            expires_epoch_seconds: ipc::now_epoch_seconds() + 300,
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
        now_epoch_seconds: ipc::now_epoch_seconds(),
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
        requested_by_sid: ipc::current_user_sid(),
        created_epoch_seconds: ipc::now_epoch_seconds(),
    };
    let request = PrivilegedRequest {
        approval: Approval {
            operation_id: plan.id.clone(),
            plan_fingerprint: plan.fingerprint(),
            account_scope: plan.account_scope.clone(),
            granted_by_sid: plan.requested_by_sid.clone(),
            expires_epoch_seconds: ipc::now_epoch_seconds() + 300,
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
        now_epoch_seconds: ipc::now_epoch_seconds(),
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
        requested_by_sid: ipc::current_user_sid(),
        created_epoch_seconds: ipc::now_epoch_seconds(),
    };
    let request = PrivilegedRequest {
        approval: Approval {
            operation_id: plan.id.clone(),
            plan_fingerprint: plan.fingerprint(),
            account_scope: plan.account_scope.clone(),
            granted_by_sid: plan.requested_by_sid.clone(),
            expires_epoch_seconds: ipc::now_epoch_seconds() + 300,
        },
        operation: PrivilegedOperation::AddStartupEntry {
            operation_id: plan.id.clone(),
            name: "MissingFixture".into(),
            command: r"C:\Fixture\missing.exe".into(),
            source: source.into(),
            registry_view: RegistryView::X64,
        },
        executing_user_sid: plan.requested_by_sid.clone(),
        now_epoch_seconds: ipc::now_epoch_seconds(),
        plan,
    };
    let input = serde_json::to_string(&request).unwrap() + "\n";
    let output = worker_output(&input, &temp.path().join("vault"));
    assert!(output.contains(r#""status":"failed""#), "{output}");
    assert!(output.contains("limited to HKLM/HKCU Run"), "{output}");
}

fn forced_msi_uninstall_key(root: &str, product_id: &str) -> String {
    format!(r"{root}\Software\Microsoft\Windows\CurrentVersion\Uninstall\{product_id}")
}

fn forced_msi_registry_record(
    root: &str,
    product_id: &str,
    owner_sid: Option<&str>,
) -> DesktopInstallSourceRecord {
    DesktopInstallSourceRecord::UninstallRegistry {
        registry_key: forced_msi_uninstall_key(root, product_id),
        registry_view: RegistryView::X64,
        display_name: "WCleaner Worker MSI Fixture".into(),
        version: Some("1.0.0".into()),
        publisher: Some("WCleaner Fixture Publisher".into()),
        install_location: None,
        uninstall_command: Some(format!("msiexec.exe /i{product_id}")),
        quiet_uninstall_command: None,
        product_id: Some(product_id.into()),
        owner_sid: owner_sid.map(str::to_string),
        size_bytes: Some(1024),
        system_component: false,
    }
}

fn forced_msi_product_record(
    product_id: &str,
    context: MsiInstallContext,
    owner_sid: Option<&str>,
) -> DesktopInstallSourceRecord {
    DesktopInstallSourceRecord::MsiProduct {
        product_id: product_id.into(),
        context,
        owner_sid: owner_sid.map(str::to_string),
        display_name: "WCleaner Worker MSI Fixture".into(),
        version: Some("1.0.0".into()),
        publisher: Some("WCleaner Fixture Publisher".into()),
        install_location: None,
        local_package: None,
    }
}

fn foreign_fixture_user_sid() -> String {
    let primary = "S-1-5-21-1000000001-1000000002-1000000003-1001";
    let alternate = "S-1-5-21-1000000001-1000000002-1000000003-1002";
    if ipc::current_user_sid().eq_ignore_ascii_case(primary) {
        alternate.into()
    } else {
        primary.into()
    }
}

fn forced_msi_fixture_output(
    document: &DesktopInstallDiscoveryFixture,
    entry_scope: AccountScope,
    operation_id: &str,
    vault: &std::path::Path,
) -> String {
    let fixture_path = vault
        .parent()
        .unwrap_or_else(|| std::path::Path::new("."))
        .join(format!("{operation_id}-inventory.json"));
    std::fs::write(&fixture_path, serde_json::to_vec_pretty(document).unwrap()).unwrap();
    let entries =
        wcleaner_windows::install_entries_from_desktop_install_discovery_fixture(document).unwrap();
    let entry = entries
        .iter()
        .find(|entry| entry.account_scope == entry_scope)
        .unwrap_or_else(|| panic!("fixture entry missing for scope {entry_scope:?}: {entries:?}"));
    let user_sid = ipc::current_user_sid();
    let now = ipc::now_epoch_seconds();
    let plan = OperationPlan {
        id: operation_id.into(),
        module: Module::DesktopUninstall,
        account_scope: entry.account_scope.clone(),
        scan_intensity: Some(Safe),
        targets: vec![CleanupTarget::InstallEntry {
            stable_id: entry.stable_id.clone(),
            expected_identity_sha256: wcleaner_core::install_entry_identity_hash(entry),
            approved_unsigned_sha256: None,
        }],
        requested_by_sid: user_sid.clone(),
        created_epoch_seconds: now,
    };
    let request = PrivilegedRequest {
        approval: Approval {
            operation_id: plan.id.clone(),
            plan_fingerprint: plan.fingerprint(),
            account_scope: plan.account_scope.clone(),
            granted_by_sid: plan.requested_by_sid.clone(),
            expires_epoch_seconds: now + 300,
        },
        operation: PrivilegedOperation::RunForcedMsiUninstaller {
            operation_id: plan.id.clone(),
            stable_id: entry.stable_id.clone(),
        },
        executing_user_sid: plan.requested_by_sid.clone(),
        now_epoch_seconds: now,
        plan,
    };
    let input = serde_json::to_string(&request).unwrap() + "\n";
    ipc::worker_output(
        &input,
        vault,
        &[(
            wcleaner_windows::TEST_DESKTOP_INSTALL_FIXTURE_ENV,
            fixture_path.as_os_str(),
        )],
    )
}

#[test]
fn worker_rejects_forced_msi_removal_for_missing_product_before_execution() {
    let temp = tempfile::tempdir().unwrap();
    let fixture_product = "{76767676-7676-4767-8767-767676767676}";
    let document = DesktopInstallDiscoveryFixture::new(vec![
        forced_msi_registry_record("HKLM", fixture_product, None),
        forced_msi_product_record(fixture_product, MsiInstallContext::Machine, None),
    ]);
    let fixture_path = temp.path().join("missing-product-inventory.json");
    std::fs::write(&fixture_path, serde_json::to_vec_pretty(&document).unwrap()).unwrap();
    let plan = OperationPlan {
        id: "op-forced-msi-missing".into(),
        module: Module::DesktopUninstall,
        account_scope: AccountScope::Machine,
        scan_intensity: Some(Safe),
        targets: vec![CleanupTarget::InstallEntry {
            stable_id: "definitely-missing-msi-product".into(),
            expected_identity_sha256: "missing-identity".into(),
            approved_unsigned_sha256: None,
        }],
        requested_by_sid: ipc::current_user_sid(),
        created_epoch_seconds: ipc::now_epoch_seconds(),
    };
    let request = PrivilegedRequest {
        approval: Approval {
            operation_id: plan.id.clone(),
            plan_fingerprint: plan.fingerprint(),
            account_scope: plan.account_scope.clone(),
            granted_by_sid: plan.requested_by_sid.clone(),
            expires_epoch_seconds: ipc::now_epoch_seconds() + 300,
        },
        operation: PrivilegedOperation::RunForcedMsiUninstaller {
            operation_id: plan.id.clone(),
            stable_id: "definitely-missing-msi-product".into(),
        },
        executing_user_sid: plan.requested_by_sid.clone(),
        now_epoch_seconds: ipc::now_epoch_seconds(),
        plan,
    };
    let input = serde_json::to_string(&request).unwrap() + "\n";
    let output = ipc::worker_output(
        &input,
        &temp.path().join("vault"),
        &[(
            wcleaner_windows::TEST_DESKTOP_INSTALL_FIXTURE_ENV,
            fixture_path.as_os_str(),
        )],
    );
    assert!(output.contains(r#""status":"failed""#), "{output}");
    assert!(
        output.contains("changed or disappeared") || output.contains("missing or ambiguous"),
        "missing forced-MSI identity must fail before execution: {output}"
    );
}

#[test]
fn worker_rejects_forced_msi_removal_for_unregistered_fixture_product_before_execution() {
    let temp = tempfile::tempdir().unwrap();
    let product = "{77777777-7777-4777-8777-777777777777}";
    let document = DesktopInstallDiscoveryFixture::new(vec![forced_msi_registry_record(
        "HKLM", product, None,
    )]);

    let output = forced_msi_fixture_output(
        &document,
        AccountScope::Machine,
        "op-forced-msi-unregistered",
        &temp.path().join("vault"),
    );

    assert!(output.contains(r#""status":"failed""#), "{output}");
    assert!(
        output.contains("is not enumerated in any install context"),
        "unregistered fixture product did not fail before execution: {output}"
    );
    assert!(
        output.contains("hiding or removing the listing is not uninstallation"),
        "unregistered fixture product recovery boundary is unclear: {output}"
    );
    assert!(
        !output.contains(r#""status":"completed""#),
        "unregistered fixture product was represented as a successful removal: {output}"
    );
}

#[test]
fn worker_rejects_forced_msi_removal_for_multiple_fixture_contexts_before_execution() {
    let temp = tempfile::tempdir().unwrap();
    let product = "{88888888-8888-4888-8888-888888888888}";
    let foreign_sid = foreign_fixture_user_sid();
    let document = DesktopInstallDiscoveryFixture::new(vec![
        forced_msi_registry_record("HKLM", product, None),
        forced_msi_product_record(product, MsiInstallContext::Machine, None),
        forced_msi_product_record(
            product,
            MsiInstallContext::UserUnmanaged,
            Some(foreign_sid.as_str()),
        ),
    ]);

    let output = forced_msi_fixture_output(
        &document,
        AccountScope::Machine,
        "op-forced-msi-multiple-contexts",
        &temp.path().join("vault"),
    );

    assert!(output.contains(r#""status":"failed""#), "{output}");
    assert!(
        output.contains("resolves to 2 install contexts"),
        "multiple fixture contexts did not fail before execution: {output}"
    );
    assert!(
        output.contains("resolve the exact machine/owning-user context instead of guessing"),
        "multiple-context recovery boundary is unclear: {output}"
    );
    assert!(
        !output.contains(r#""status":"completed""#),
        "ambiguous multi-context product was represented as a successful removal: {output}"
    );
}

#[test]
fn worker_rejects_forced_msi_removal_for_foreign_fixture_user_before_execution() {
    let temp = tempfile::tempdir().unwrap();
    let product = "{99999999-9999-4999-8999-999999999999}";
    let foreign_sid = foreign_fixture_user_sid();
    let document = DesktopInstallDiscoveryFixture::new(vec![
        forced_msi_registry_record("HKCU", product, Some(foreign_sid.as_str())),
        forced_msi_product_record(
            product,
            MsiInstallContext::UserUnmanaged,
            Some(foreign_sid.as_str()),
        ),
    ]);

    let output = forced_msi_fixture_output(
        &document,
        AccountScope::CurrentUser,
        "op-forced-msi-foreign-user",
        &temp.path().join("vault"),
    );

    assert!(output.contains(r#""status":"failed""#), "{output}");
    assert!(
        output.contains("different user's install context"),
        "foreign-user fixture context did not fail before execution: {output}"
    );
    assert!(
        output.contains("use a vendor-supported path in that user's context"),
        "foreign-user recovery boundary is unclear: {output}"
    );
    assert!(
        !output.contains(r#""status":"completed""#),
        "foreign-user product was represented as a successful removal: {output}"
    );
}

#[test]
fn worker_rejects_forced_msi_removal_for_incomplete_fixture_enumeration_before_execution() {
    let temp = tempfile::tempdir().unwrap();
    let product = "{AAAAAAAA-AAAA-4AAA-8AAA-AAAAAAAAAAAA}";
    let mut document = DesktopInstallDiscoveryFixture::new(vec![
        forced_msi_registry_record("HKLM", product, None),
        forced_msi_product_record(product, MsiInstallContext::Machine, None),
    ]);
    document.msi_enumeration_issues.push(MsiEnumerationIssue {
        context: MsiInstallContext::UserUnmanaged,
        user_scope: MsiEnumerationUserScope::AllUsers,
        status: 5,
    });

    let output = forced_msi_fixture_output(
        &document,
        AccountScope::Machine,
        "op-forced-msi-incomplete-enumeration",
        &temp.path().join("vault"),
    );

    assert!(output.contains(r#""status":"failed""#), "{output}");
    assert!(
        output.contains("context enumeration for product code") && output.contains("is incomplete"),
        "incomplete fixture enumeration did not fail before execution: {output}"
    );
    assert!(
        output.contains("Windows status 5"),
        "incomplete-enumeration evidence omitted the failing status: {output}"
    );
    assert!(
        output.contains("instead of guessing machine/user context"),
        "incomplete-enumeration recovery boundary is unclear: {output}"
    );
    assert!(
        !output.contains(r#""status":"completed""#),
        "incompletely enumerated product was represented as a successful removal: {output}"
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
        requested_by_sid: ipc::current_user_sid(),
        created_epoch_seconds: ipc::now_epoch_seconds(),
    };
    let request = PrivilegedRequest {
        approval: Approval {
            operation_id: plan.id.clone(),
            plan_fingerprint: plan.fingerprint(),
            account_scope: plan.account_scope.clone(),
            granted_by_sid: plan.requested_by_sid.clone(),
            expires_epoch_seconds: ipc::now_epoch_seconds() + 300,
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
        now_epoch_seconds: ipc::now_epoch_seconds(),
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
        requested_by_sid: ipc::current_user_sid(),
        created_epoch_seconds: ipc::now_epoch_seconds(),
    };
    let request = PrivilegedRequest {
        approval: Approval {
            operation_id: plan.id.clone(),
            plan_fingerprint: plan.fingerprint(),
            account_scope: plan.account_scope.clone(),
            granted_by_sid: plan.requested_by_sid.clone(),
            expires_epoch_seconds: ipc::now_epoch_seconds() + 300,
        },
        operation: PrivilegedOperation::SecurelyDeletePath {
            operation_id: plan.id.clone(),
            path: r"C:\Windows\wcleaner-fixture-must-not-delete".into(),
            passes: 1,
            allow_user_data: false,
            expected_fingerprint: "fingerprint".into(),
        },
        executing_user_sid: plan.requested_by_sid.clone(),
        now_epoch_seconds: ipc::now_epoch_seconds(),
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
        requested_by_sid: ipc::current_user_sid(),
        created_epoch_seconds: ipc::now_epoch_seconds(),
    };
    let request = PrivilegedRequest {
        approval: Approval {
            operation_id: plan.id.clone(),
            plan_fingerprint: plan.fingerprint(),
            account_scope: plan.account_scope.clone(),
            granted_by_sid: plan.requested_by_sid.clone(),
            expires_epoch_seconds: ipc::now_epoch_seconds() + 300,
        },
        operation: PrivilegedOperation::DeleteApprovedTargets {
            operation_id: plan.id.clone(),
        },
        executing_user_sid: plan.requested_by_sid.clone(),
        now_epoch_seconds: ipc::now_epoch_seconds(),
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
        requested_by_sid: ipc::current_user_sid(),
        created_epoch_seconds: ipc::now_epoch_seconds(),
    };
    let request = PrivilegedRequest {
        approval: Approval {
            operation_id: plan.id.clone(),
            plan_fingerprint: plan.fingerprint(),
            account_scope: plan.account_scope.clone(),
            granted_by_sid: plan.requested_by_sid.clone(),
            expires_epoch_seconds: ipc::now_epoch_seconds() + 300,
        },
        operation: PrivilegedOperation::SecurelyDeletePath {
            operation_id: plan.id.clone(),
            path: target.display().to_string(),
            passes: 1,
            allow_user_data: false,
            expected_fingerprint: preview.fingerprint,
        },
        executing_user_sid: plan.requested_by_sid.clone(),
        now_epoch_seconds: ipc::now_epoch_seconds(),
        plan,
    };
    let input = serde_json::to_string(&request).unwrap() + "\n";
    let output = worker_output(&input, &temp.path().join("vault"));
    assert!(output.contains(r#""status":"failed""#), "{output}");
    assert!(output.contains("changed since approval"), "{output}");
    assert_eq!(std::fs::read(&target).unwrap(), b"changed-after-review");
}
