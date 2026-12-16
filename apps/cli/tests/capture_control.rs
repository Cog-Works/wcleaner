#![cfg(windows)]

use std::process::Command;

fn cli_output(args: &[&str]) -> std::process::Output {
    Command::new(env!("CARGO_BIN_EXE_wcleaner-cli"))
        .args(args)
        .output()
        .unwrap()
}

fn cli_output_with_capture_etw_state(
    args: &[&str],
    etw_state_path: &std::path::Path,
) -> std::process::Output {
    Command::new(env!("CARGO_BIN_EXE_wcleaner-cli"))
        .args(args)
        .env(wcleaner_capture::TEST_CAPTURE_ETW_STATE_ENV, etw_state_path)
        .output()
        .unwrap()
}

fn write_capture_etw_fixture(path: &std::path::Path, running_sessions: &[&str]) {
    let fixture = serde_json::json!({
        "schema_version": 1,
        "running_sessions": running_sessions,
    });
    std::fs::write(path, serde_json::to_vec_pretty(&fixture).unwrap()).unwrap();
}

fn write_state(root: &std::path::Path, status: &str) {
    let state = serde_json::json!({
        "schema_version": 1,
        "session_name": "wcleaner-control-fixture",
        "owner_process_id": 1,
        "started_epoch_seconds": 1,
        "status": status,
    });
    std::fs::write(
        root.join("capture.session-state.json"),
        serde_json::to_vec_pretty(&state).unwrap(),
    )
    .unwrap();
}

#[test]
fn capture_control_requests_are_written_only_for_the_matching_live_state() {
    let temp = tempfile::tempdir().unwrap();
    let root = temp.path().join("artifacts");
    std::fs::create_dir(&root).unwrap();
    write_state(&root, "active");

    let pause = cli_output(&[
        "trace",
        "pause-capture",
        "--artifact-root",
        &root.display().to_string(),
    ]);
    assert!(
        pause.status.success(),
        "pause failed: {}",
        String::from_utf8_lossy(&pause.stderr)
    );
    assert_eq!(
        std::fs::read_to_string(root.join("capture-control.request")).unwrap(),
        "pause"
    );

    let duplicate = cli_output(&[
        "trace",
        "pause-capture",
        "--artifact-root",
        &root.display().to_string(),
    ]);
    assert!(!duplicate.status.success());
    let duplicate_stderr: serde_json::Value = serde_json::from_slice(&duplicate.stderr).unwrap();
    assert_eq!(duplicate_stderr["error"]["exit_code"].as_u64(), Some(5));
    assert!(
        duplicate_stderr["error"]["message"]
            .as_str()
            .is_some_and(|message| message.contains("already pending")),
        "unexpected duplicate error: {duplicate_stderr}"
    );

    std::fs::remove_file(root.join("capture-control.request")).unwrap();
    write_state(&root, "paused");
    let resume = cli_output(&[
        "trace",
        "resume-capture",
        "--artifact-root",
        &root.display().to_string(),
    ]);
    assert!(
        resume.status.success(),
        "resume failed: {}",
        String::from_utf8_lossy(&resume.stderr)
    );
    assert_eq!(
        std::fs::read_to_string(root.join("capture-control.request")).unwrap(),
        "resume"
    );
}

#[test]
fn capture_control_refuses_missing_or_wrong_state_before_writing() {
    let temp = tempfile::tempdir().unwrap();
    let missing = temp.path().join("missing");
    let output = cli_output(&[
        "trace",
        "pause-capture",
        "--artifact-root",
        &missing.display().to_string(),
    ]);
    assert!(!output.status.success());
    let stderr: serde_json::Value = serde_json::from_slice(&output.stderr).unwrap();
    assert_eq!(stderr["error"]["exit_code"].as_u64(), Some(4));

    let root = temp.path().join("artifacts");
    std::fs::create_dir(&root).unwrap();
    write_state(&root, "paused");
    let wrong_state = cli_output(&[
        "trace",
        "pause-capture",
        "--artifact-root",
        &root.display().to_string(),
    ]);
    assert!(!wrong_state.status.success());
    let wrong_stderr: serde_json::Value = serde_json::from_slice(&wrong_state.stderr).unwrap();
    assert_eq!(wrong_stderr["error"]["exit_code"].as_u64(), Some(5));
    assert!(
        !root.join("capture-control.request").exists(),
        "wrong-state request wrote a control file"
    );
}

#[test]
fn capture_cancel_request_is_written_for_active_or_paused_states_only() {
    let temp = tempfile::tempdir().unwrap();
    let root = temp.path().join("artifacts");
    std::fs::create_dir(&root).unwrap();

    for status in ["active", "paused"] {
        write_state(&root, status);
        let output = cli_output(&[
            "trace",
            "cancel-capture",
            "--artifact-root",
            &root.display().to_string(),
        ]);
        assert!(
            output.status.success(),
            "cancel from {status} failed: {}",
            String::from_utf8_lossy(&output.stderr)
        );
        assert_eq!(
            std::fs::read_to_string(root.join("capture-control.request")).unwrap(),
            "cancel"
        );
        std::fs::remove_file(root.join("capture-control.request")).unwrap();
    }

    write_state(&root, "finalized");
    let finalized = cli_output(&[
        "trace",
        "cancel-capture",
        "--artifact-root",
        &root.display().to_string(),
    ]);
    assert!(!finalized.status.success());
    let stderr: serde_json::Value = serde_json::from_slice(&finalized.stderr).unwrap();
    assert_eq!(stderr["error"]["exit_code"].as_u64(), Some(5));
    assert!(
        !root.join("capture-control.request").exists(),
        "terminal-state cancellation wrote a control file"
    );
}

#[test]
fn capture_reconcile_marks_interrupted_wcleaner_session_cancelled() {
    let temp = tempfile::tempdir().unwrap();
    let root = temp.path().join("artifacts");
    std::fs::create_dir(&root).unwrap();
    write_state(&root, "active");
    let etw_state = temp.path().join("capture-etw-state.json");
    write_capture_etw_fixture(&etw_state, &["wcleaner-control-fixture"]);

    let output = cli_output_with_capture_etw_state(
        &[
            "trace",
            "reconcile-capture",
            "--artifact-root",
            &root.display().to_string(),
        ],
        &etw_state,
    );
    assert!(
        output.status.success(),
        "reconcile failed: {}",
        String::from_utf8_lossy(&output.stderr)
    );
    let stdout: serde_json::Value = serde_json::from_slice(&output.stdout).unwrap();
    assert_eq!(
        stdout["initial_recovery"].as_str(),
        Some("interrupted-requires-reconciliation")
    );
    assert_eq!(stdout["recovery"].as_str(), Some("cancelled-discard"));
    assert_eq!(stdout["kernel_trace_stopped"].as_bool(), Some(true));
    let state: serde_json::Value =
        serde_json::from_slice(&std::fs::read(root.join("capture.session-state.json")).unwrap())
            .unwrap();
    assert_eq!(state["status"].as_str(), Some("cancelled"));
    let etw_state: serde_json::Value =
        serde_json::from_slice(&std::fs::read(&etw_state).unwrap()).unwrap();
    assert_eq!(etw_state["running_sessions"], serde_json::json!([]));
}

#[test]
fn capture_reconcile_accepts_missing_interrupted_kernel_session() {
    let temp = tempfile::tempdir().unwrap();
    let root = temp.path().join("artifacts");
    std::fs::create_dir(&root).unwrap();
    write_state(&root, "active");
    let etw_state = temp.path().join("capture-etw-state.json");
    write_capture_etw_fixture(&etw_state, &[]);

    let output = cli_output_with_capture_etw_state(
        &[
            "trace",
            "reconcile-capture",
            "--artifact-root",
            &root.display().to_string(),
        ],
        &etw_state,
    );
    assert!(
        output.status.success(),
        "missing-session reconcile failed: {}",
        String::from_utf8_lossy(&output.stderr)
    );
    let stdout: serde_json::Value = serde_json::from_slice(&output.stdout).unwrap();
    assert_eq!(stdout["recovery"].as_str(), Some("cancelled-discard"));
    let state: serde_json::Value =
        serde_json::from_slice(&std::fs::read(root.join("capture.session-state.json")).unwrap())
            .unwrap();
    assert_eq!(state["status"].as_str(), Some("cancelled"));
}

#[test]
fn capture_reconcile_etw_fixture_errors_fail_closed() {
    let temp = tempfile::tempdir().unwrap();
    let root = temp.path().join("artifacts");
    std::fs::create_dir(&root).unwrap();
    write_state(&root, "active");
    let etw_state = temp.path().join("capture-etw-state.json");
    std::fs::write(&etw_state, b"not-json").unwrap();

    let output = cli_output_with_capture_etw_state(
        &[
            "trace",
            "reconcile-capture",
            "--artifact-root",
            &root.display().to_string(),
        ],
        &etw_state,
    );
    assert!(!output.status.success());
    let stderr: serde_json::Value = serde_json::from_slice(&output.stderr).unwrap();
    assert_eq!(stderr["error"]["exit_code"].as_u64(), Some(5));
    assert!(
        stderr["error"]["message"]
            .as_str()
            .is_some_and(|message| message.contains("test capture ETW fixture")),
        "unexpected fixture error: {stderr}"
    );
    let state: serde_json::Value =
        serde_json::from_slice(&std::fs::read(root.join("capture.session-state.json")).unwrap())
            .unwrap();
    assert_eq!(state["status"].as_str(), Some("active"));
    assert_eq!(std::fs::read(&etw_state).unwrap(), b"not-json");
}

#[test]
fn capture_reconcile_refuses_non_wcleaner_or_malformed_interrupted_journals() {
    let temp = tempfile::tempdir().unwrap();

    let foreign = temp.path().join("foreign");
    std::fs::create_dir(&foreign).unwrap();
    let foreign_state = serde_json::json!({
        "schema_version": 1,
        "session_name": "NT Kernel Logger",
        "owner_process_id": 1,
        "started_epoch_seconds": 1,
        "status": "active",
    });
    std::fs::write(
        foreign.join("capture.session-state.json"),
        serde_json::to_vec_pretty(&foreign_state).unwrap(),
    )
    .unwrap();
    let output = cli_output(&[
        "trace",
        "reconcile-capture",
        "--artifact-root",
        &foreign.display().to_string(),
    ]);
    assert!(!output.status.success());
    let stderr: serde_json::Value = serde_json::from_slice(&output.stderr).unwrap();
    assert_eq!(stderr["error"]["exit_code"].as_u64(), Some(4));
    let state: serde_json::Value =
        serde_json::from_slice(&std::fs::read(foreign.join("capture.session-state.json")).unwrap())
            .unwrap();
    assert_eq!(state["status"].as_str(), Some("active"));

    let malformed = temp.path().join("malformed");
    std::fs::create_dir(&malformed).unwrap();
    std::fs::write(malformed.join("capture.session-state.json"), b"not-json").unwrap();
    let output = cli_output(&[
        "trace",
        "reconcile-capture",
        "--artifact-root",
        &malformed.display().to_string(),
    ]);
    assert!(!output.status.success());
    assert_eq!(
        std::fs::read(malformed.join("capture.session-state.json")).unwrap(),
        b"not-json"
    );
}

#[test]
fn post_install_capture_window_is_bounded_and_broad_capture_is_accepted() {
    let broad = cli_output(&[
        "trace",
        "capture-run",
        "--log-id",
        "post-window-fixture",
        "--display-name",
        "post-window-fixture",
        "--broad-capture",
        "--scope-to-installer",
        "--post-install-capture-seconds",
        "1",
        "--installer",
        "fixture.exe",
    ]);
    assert!(!broad.status.success());
    let broad_stderr: serde_json::Value = serde_json::from_slice(&broad.stderr).unwrap();
    assert_eq!(broad_stderr["error"]["exit_code"].as_u64(), Some(1));
    assert!(
        !broad_stderr["error"]["message"]
            .as_str()
            .is_some_and(|message| message.contains("requires an explicit --scope-root")),
        "broad post-install capture is still rejected for missing scope root: {broad_stderr}"
    );

    let unbounded = cli_output(&[
        "trace",
        "capture-run",
        "--log-id",
        "post-window-fixture",
        "--display-name",
        "post-window-fixture",
        "--scope-root",
        r"C:\Fixture",
        "--post-install-capture-seconds",
        "3601",
        "--installer",
        "fixture.exe",
    ]);
    assert!(!unbounded.status.success());
    let unbounded_stderr: serde_json::Value = serde_json::from_slice(&unbounded.stderr).unwrap();
    assert_eq!(unbounded_stderr["error"]["exit_code"].as_u64(), Some(4));
    assert!(
        unbounded_stderr["error"]["message"]
            .as_str()
            .is_some_and(|message| message.contains("at most 3600")),
        "unexpected unbounded-window error: {unbounded_stderr}"
    );
}

#[test]
fn capture_process_path_options_are_validated_before_installer_launch() {
    let temp = tempfile::tempdir().unwrap();
    let local_app_data = temp.path().join("local-app-data");
    std::fs::create_dir(&local_app_data).unwrap();
    let run = |extra: &[&str]| {
        let mut args = vec![
            "trace",
            "capture-run",
            "--log-id",
            "process-options-fixture",
            "--display-name",
            "process-options-fixture",
            "--scope-root",
            r"C:\wc-fixture",
            "--scope-to-installer",
        ];
        args.extend_from_slice(extra);
        args.extend(["--installer", r"C:\wc-fixture\setup.exe"]);
        Command::new(env!("CARGO_BIN_EXE_wcleaner-cli"))
            .args(args)
            .env("LOCALAPPDATA", &local_app_data)
            .output()
            .unwrap()
    };

    let relative = run(&["--include-process-path", r"wc-fixture\msiexec.exe"]);
    assert!(!relative.status.success());
    let relative_stderr = String::from_utf8_lossy(&relative.stderr);
    assert!(
        relative_stderr.contains("requires exact absolute process image paths"),
        "unexpected relative-path error: {relative_stderr}"
    );

    let wildcard = run(&["--include-process-path", r"C:\wc-fixture\*.exe"]);
    assert!(!wildcard.status.success());
    let wildcard_stderr = String::from_utf8_lossy(&wildcard.stderr);
    assert!(
        wildcard_stderr.contains("requires exact absolute process image paths"),
        "wildcard process inclusion was not rejected: {wildcard_stderr}"
    );

    let unscoped_args = vec![
        "trace",
        "capture-run",
        "--log-id",
        "process-options-fixture",
        "--display-name",
        "process-options-fixture",
        "--scope-root",
        r"C:\wc-fixture",
        "--include-process-path",
        r"C:\wc-fixture\msiexec.exe",
        "--installer",
        r"C:\wc-fixture\setup.exe",
    ];
    let unscoped = Command::new(env!("CARGO_BIN_EXE_wcleaner-cli"))
        .args(unscoped_args)
        .env("LOCALAPPDATA", &local_app_data)
        .output()
        .unwrap();
    assert!(!unscoped.status.success());
    let unscoped_stderr = String::from_utf8_lossy(&unscoped.stderr);
    assert!(
        unscoped_stderr.contains("requires --scope-to-installer or --scope-process-pid"),
        "unscoped include process option was not rejected: {unscoped_stderr}"
    );

    let valid_shape = run(&[
        "--include-process-path",
        r"C:\wc-fixture\msiexec.exe",
        "--exclude-process-path",
        r"C:\wc-fixture\excluded-helper.exe",
    ]);
    assert!(!valid_shape.status.success());
    let valid_stderr = String::from_utf8_lossy(&valid_shape.stderr);
    assert!(
        !valid_stderr.contains("requires exact absolute process image paths"),
        "valid absolute process options were rejected: {valid_stderr}"
    );
    assert!(
        valid_stderr.contains("monitored installer path")
            && valid_stderr.contains("cannot be resolved"),
        "capture did not reach installer revalidation after accepting process options: {valid_stderr}"
    );
}
