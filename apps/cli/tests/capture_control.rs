#![cfg(windows)]

use std::process::Command;

fn cli_output(args: &[&str]) -> std::process::Output {
    Command::new(env!("CARGO_BIN_EXE_wcleaner-cli"))
        .args(args)
        .output()
        .unwrap()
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
