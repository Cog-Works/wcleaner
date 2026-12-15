#![cfg(windows)]

use std::path::Path;
use std::process::Command;

fn cli_output(args: &[&str], custom_store: &Path) -> std::process::Output {
    Command::new(env!("CARGO_BIN_EXE_wcleaner-cli"))
        .args(args)
        .current_dir(custom_store.parent().unwrap())
        .env("LOCALAPPDATA", custom_store.parent().unwrap())
        .env("APPDATA", custom_store.parent().unwrap())
        .env(
            wcleaner_core::windows_tools::CUSTOM_WINDOWS_TOOLS_PATH_ENV,
            custom_store,
        )
        .output()
        .unwrap()
}

fn cli_json(args: &[&str], custom_store: &Path) -> serde_json::Value {
    let output = cli_output(args, custom_store);
    assert!(
        output.status.success(),
        "CLI failed: status={:?}\nstdout={}\nstderr={}",
        output.status,
        String::from_utf8_lossy(&output.stdout),
        String::from_utf8_lossy(&output.stderr)
    );
    serde_json::from_slice(&output.stdout).unwrap_or_else(|error| {
        panic!(
            "stdout was not JSON: {error}; stdout={}",
            String::from_utf8_lossy(&output.stdout)
        )
    })
}

fn cli_error(args: &[&str], custom_store: &Path) -> (i32, serde_json::Value) {
    let output = cli_output(args, custom_store);
    assert!(
        !output.status.success(),
        "CLI unexpectedly succeeded: stdout={}",
        String::from_utf8_lossy(&output.stdout)
    );
    (
        output.status.code().unwrap_or(-1),
        serde_json::from_slice(&output.stderr).unwrap_or_else(|error| {
            panic!(
                "stderr was not JSON: {error}; stderr={}",
                String::from_utf8_lossy(&output.stderr)
            )
        }),
    )
}

fn unused_custom_store(temp: &tempfile::TempDir) -> std::path::PathBuf {
    temp.path().join("custom-tools.json")
}

#[test]
fn matrix_schema_v2_records_all_reference_tools_without_launching() {
    let temp = tempfile::tempdir().unwrap();
    let custom_store = unused_custom_store(&temp);
    let output_path = temp.path().join("matrix.json");
    let output_path_text = output_path.display().to_string();
    let output = cli_output(
        &["tools", "matrix", "--output", &output_path_text],
        &custom_store,
    );
    assert!(
        output.status.success(),
        "matrix export failed: stdout={}\nstderr={}",
        String::from_utf8_lossy(&output.stdout),
        String::from_utf8_lossy(&output.stderr)
    );

    let matrix: serde_json::Value = serde_json::from_slice(&std::fs::read(&output_path).unwrap())
        .unwrap_or_else(|error| panic!("matrix file was not JSON: {error}"));
    assert_eq!(matrix["schema_version"].as_u64(), Some(2));
    assert!(
        !matrix["platform"]["process_architecture"]
            .as_str()
            .unwrap_or_default()
            .is_empty()
    );
    assert_eq!(
        matrix["reference_matrix"]["columns"]
            .as_array()
            .unwrap()
            .len(),
        10
    );
    let tools = matrix["tools"].as_array().expect("reference tools array");
    assert_eq!(tools.len(), 22);
    let ordered_ids = tools
        .iter()
        .map(|tool| tool["id"].as_str().unwrap().to_string())
        .collect::<Vec<_>>();
    assert_eq!(
        ordered_ids,
        [
            "system-restore",
            "network-information",
            "security-center",
            "system-properties",
            "system-information",
            "netstat",
            "on-screen-keyboard",
            "disk-defragmenter",
            "services",
            "shared-folders",
            "group-policy",
            "windows-components",
            "malicious-software-removal",
            "backup-restore",
            "task-scheduler",
            "check-disk",
            "system-file-checker",
            "disk-cleanup",
            "resource-monitor",
            "dism-restore-health",
            "flush-dns",
            "directx-diagnostic",
        ]
    );
    let mut ids = ordered_ids.clone();
    ids.sort();
    ids.dedup();
    assert_eq!(ids.len(), 22);

    let row_by_id = |id: &str| {
        tools
            .iter()
            .find(|row| row["id"].as_str() == Some(id))
            .unwrap_or_else(|| panic!("missing matrix row {id}"))
    };
    let reference_platforms = |id: &str| {
        row_by_id(id)["reference_platforms"]
            .as_array()
            .expect("reference platform array")
            .iter()
            .map(|platform| platform.as_str().unwrap())
            .collect::<Vec<_>>()
    };
    let all_columns = [
        "windows-7-x86",
        "windows-7-x64",
        "windows-8-pro-x86",
        "windows-8-pro-x64",
        "windows-8-1-x86",
        "windows-8-1-x64",
        "windows-10-x86",
        "windows-10-x64",
        "windows-11-x64",
        "windows-server-2012-r2-x64",
    ];
    let client_columns = &all_columns[..9];
    let assert_platforms = |id: &str, expected: &[&str]| {
        assert_eq!(
            reference_platforms(id),
            expected,
            "reference matrix columns differ for {id}"
        );
    };
    for id in [
        "network-information",
        "system-properties",
        "system-information",
        "netstat",
        "on-screen-keyboard",
        "disk-defragmenter",
        "services",
        "shared-folders",
        "group-policy",
        "task-scheduler",
        "check-disk",
        "system-file-checker",
        "disk-cleanup",
        "resource-monitor",
        "flush-dns",
        "directx-diagnostic",
    ] {
        assert_platforms(id, &all_columns);
    }
    for id in [
        "system-restore",
        "security-center",
        "windows-components",
        "backup-restore",
    ] {
        assert_platforms(id, client_columns);
    }
    assert_platforms(
        "malicious-software-removal",
        &[
            "windows-7-x86",
            "windows-7-x64",
            "windows-8-pro-x64",
            "windows-8-1-x64",
            "windows-10-x86",
            "windows-10-x64",
            "windows-11-x64",
            "windows-server-2012-r2-x64",
        ],
    );
    assert_platforms(
        "dism-restore-health",
        &[
            "windows-8-pro-x86",
            "windows-8-pro-x64",
            "windows-8-1-x86",
            "windows-8-1-x64",
            "windows-10-x86",
            "windows-10-x64",
            "windows-11-x64",
            "windows-server-2012-r2-x64",
        ],
    );
    assert!(
        row_by_id("security-center")["arguments"]
            .as_array()
            .expect("security center arguments")
            .iter()
            .any(|argument| argument
                .as_str()
                .is_some_and(|value| value.to_ascii_lowercase().ends_with(r"\wscui.cpl")))
    );
    assert!(
        row_by_id("windows-components")["program"]
            .as_str()
            .is_some_and(|program| program
                .to_ascii_lowercase()
                .ends_with(r"\optionalfeatures.exe"))
    );
    assert_eq!(
        row_by_id("windows-components")["requires_elevation"].as_bool(),
        Some(true)
    );
    assert!(
        row_by_id("group-policy")["reference_platform_note"]
            .as_str()
            .is_some_and(|note| note.contains("(Pro)"))
    );
    let system_restore_platforms = reference_platforms("system-restore");
    assert_eq!(system_restore_platforms.len(), 9);
    assert!(!system_restore_platforms.contains(&"windows-server-2012-r2-x64"));
    let removal_platforms = reference_platforms("malicious-software-removal");
    assert!(!removal_platforms.contains(&"windows-8-pro-x86"));
    assert!(!removal_platforms.contains(&"windows-8-1-x86"));
    assert!(removal_platforms.contains(&"windows-server-2012-r2-x64"));
    let dism_platforms = reference_platforms("dism-restore-health");
    assert!(!dism_platforms.contains(&"windows-7-x86"));
    assert!(!dism_platforms.contains(&"windows-7-x64"));
    assert!(dism_platforms.contains(&"windows-server-2012-r2-x64"));
    for row in tools {
        assert_eq!(row["origin"].as_str(), Some("builtin"));
        assert!(!row["help_summary"].as_str().unwrap_or_default().is_empty());
        assert!(!row["side_effect"].as_str().unwrap_or_default().is_empty());
        assert!(
            !row["reference_platforms"]
                .as_array()
                .unwrap_or(&Vec::new())
                .is_empty()
        );
        assert!(matches!(
            row["platform_result"].as_str(),
            Some("available_not_launched" | "disabled_unavailable")
        ));
        assert!(matches!(
            row["launch_result"].as_str(),
            Some("not_attempted" | "not_attempted_disabled_unavailable")
        ));
        let repair = row["repair_result"].as_str().unwrap_or_default();
        assert!(
            matches!(
                repair,
                "not_evaluated_tool_unavailable"
                    | "not_evaluated_launch_is_not_repair_completion"
                    | "not_applicable_no_repair_semantics"
            ),
            "unexpected repair result {repair:?}"
        );
        assert_ne!(repair, "completed");
    }
    assert_eq!(matrix["summary"]["tool_count"].as_u64(), Some(22));
    assert_eq!(
        matrix["summary"]["launch_probes_attempted"].as_u64(),
        Some(0)
    );
    assert_eq!(matrix["summary"]["repair_completions"].as_u64(), Some(0));
    assert_eq!(matrix["summary"]["custom_tool_count"].as_u64(), Some(0));
}

#[test]
fn custom_tools_add_list_launch_edit_and_remove_through_real_cli() {
    let temp = tempfile::tempdir().unwrap();
    let custom_store = unused_custom_store(&temp);
    let program = temp.path().join("Fixture Tool.exe");
    std::fs::copy(env!("CARGO_BIN_EXE_wcleaner-cli"), &program).unwrap();
    let launch_marker = temp.path().join("child matrix.json");

    let (exit, error) = cli_error(
        &[
            "tools",
            "add",
            "--id",
            "relative-tool",
            "--name",
            "Rejected fixture",
            "--program",
            r"relative\fixture.exe",
            "--read-only",
        ],
        &custom_store,
    );
    assert_eq!(exit, 4);
    assert_eq!(error["error"]["class"].as_str(), Some("target_invalid"));
    assert!(!custom_store.exists());

    let (exit, error) = cli_error(
        &[
            "tools",
            "add",
            "--id",
            "stream-tool",
            "--name",
            "Rejected stream fixture",
            "--program",
            r"C:\fixture\tool:stream.exe",
            "--read-only",
        ],
        &custom_store,
    );
    assert_eq!(exit, 4);
    assert_eq!(error["error"]["class"].as_str(), Some("target_invalid"));
    assert!(!custom_store.exists());

    let (exit, error) = cli_error(
        &[
            "tools",
            "add",
            "--id",
            "extended-path-tool",
            "--name",
            "Rejected extended-path fixture",
            "--program",
            r"\\?\C:\fixture\tool.exe",
            "--read-only",
        ],
        &custom_store,
    );
    assert_eq!(exit, 4);
    assert_eq!(error["error"]["class"].as_str(), Some("target_invalid"));
    assert!(!custom_store.exists());

    let manifest = program.with_extension("exe.manifest");
    std::fs::write(
        &manifest,
        r#"<assembly><requestedExecutionLevel level="requireAdministrator"/></assembly>"#,
    )
    .unwrap();
    let (exit, error) = cli_error(
        &[
            "tools",
            "add",
            "--id",
            "elevated-fixture",
            "--name",
            "Rejected fixture",
            "--program",
            program.to_str().unwrap(),
            "--read-only",
        ],
        &custom_store,
    );
    assert_eq!(exit, 4);
    assert!(
        error["error"]["message"]
            .as_str()
            .unwrap()
            .contains("elevation")
    );
    assert!(!custom_store.exists());
    std::fs::remove_file(manifest).unwrap();

    let added = cli_json(
        &[
            "tools",
            "add",
            "--id",
            "fixture-tool",
            "--name",
            "Fixture Tool",
            "--program",
            program.to_str().unwrap(),
            "--arg=tools",
            "--arg=matrix",
            "--arg=--output",
            "--arg",
            launch_marker.to_str().unwrap(),
            "--read-only",
            "--description",
            "hermetic no-output process fixture",
        ],
        &custom_store,
    );
    assert_eq!(added["status"].as_str(), Some("added"));
    assert_eq!(added["tool"]["origin"].as_str(), Some("custom"));
    assert_eq!(added["tool"]["console_backed"], true);
    assert_eq!(added["tool"]["changes_system_state"].as_bool(), Some(false));

    let list = cli_json(&["tools", "list", "--match", "fixture*"], &custom_store);
    let rows = list.as_array().expect("tools list array");
    let row = rows
        .iter()
        .find(|row| row["id"].as_str() == Some("fixture-tool"))
        .expect("custom row in list");
    assert_eq!(row["origin"].as_str(), Some("custom"));
    assert_eq!(row["available"].as_bool(), Some(true));

    let inspect = cli_json(&["tools", "inspect", "--id", "fixture-tool"], &custom_store);
    assert_eq!(
        inspect["default_invocation"]["confirmation_required"].as_bool(),
        Some(false)
    );
    assert_eq!(
        inspect["default_invocation"]["launch_is_completion"].as_bool(),
        Some(false)
    );

    let dry_run = cli_json(
        &["tools", "launch", "--id", "fixture-tool", "--dry-run"],
        &custom_store,
    );
    assert_eq!(dry_run["dry_run"].as_bool(), Some(true));
    assert_eq!(
        dry_run["invocation"]["confirmation_required"].as_bool(),
        Some(false)
    );
    assert_eq!(
        dry_run["invocation"]["requires_elevation"].as_bool(),
        Some(false)
    );
    assert_eq!(
        dry_run["invocation"]["arguments"].as_array().unwrap().len(),
        4
    );

    let database = temp.path().join("history.db");
    let database_text = database.display().to_string();
    let args = [
        "tools",
        "launch",
        "--id",
        "fixture-tool",
        "--database",
        &database_text,
    ];
    if wcleaner_windows::current_process_is_elevated() != Some(false) {
        let (exit, error) = cli_error(&args, &custom_store);
        assert_eq!(exit, 5);
        assert!(
            error["error"]["message"]
                .as_str()
                .unwrap()
                .contains("unelevated")
        );
        assert!(!database.exists());
        assert!(!launch_marker.exists());
        return;
    }
    let launched = cli_json(&args, &custom_store);
    assert_eq!(
        launched["launch_result"].as_str(),
        Some("process_start_succeeded")
    );
    assert_eq!(launched["repair_completed"].as_bool(), Some(false));
    assert_eq!(launched["elevation_brokered"].as_bool(), Some(false));
    assert!(launched["process_id"].as_u64().is_some());
    assert_eq!(launched["history_recorded"].as_bool(), Some(true));
    assert!(launched["history_error"].is_null());
    assert!(
        launched["operation_id"]
            .as_str()
            .unwrap_or_default()
            .starts_with("windows-tool-launch-")
    );
    assert!(database.is_file());
    let mut marker_observed = false;
    for _ in 0..100 {
        if launch_marker.is_file() {
            marker_observed = true;
            break;
        }
        std::thread::sleep(std::time::Duration::from_millis(50));
    }
    assert!(
        marker_observed,
        "the custom fixture process did not write its hermetic launch marker"
    );
    let child_matrix: serde_json::Value =
        serde_json::from_slice(&std::fs::read(&launch_marker).unwrap()).unwrap();
    assert_eq!(child_matrix["summary"]["launch_probe_records"], 0);
    std::fs::remove_file(&launch_marker).unwrap();
    let operation_id = launched["operation_id"].as_str().unwrap().to_string();
    let history = wcleaner_storage::ReadOnlyStore::open_existing(&database).unwrap();
    let history_record = history
        .operation_history_record(&operation_id)
        .unwrap()
        .expect("journaled Windows tool launch");
    assert_eq!(history_record.module, "WindowsTools");
    assert_eq!(history_record.state, "completed");
    assert_eq!(history_record.items.len(), 1);
    assert_eq!(history_record.items[0].state, "completed");
    let item_payload: serde_json::Value =
        serde_json::from_str(&history_record.items[0].payload_json).unwrap();
    assert_eq!(item_payload["repair_completed"].as_bool(), Some(false));
    assert_eq!(
        item_payload["launch_result"].as_str(),
        Some("process_start_succeeded")
    );

    let edited = cli_json(
        &[
            "tools",
            "edit",
            "--id",
            "fixture-tool",
            "--name",
            "Fixture Tool Edited",
            "--mark-state-changing",
        ],
        &custom_store,
    );
    assert_eq!(edited["status"].as_str(), Some("updated"));
    assert_eq!(edited["tool"]["changes_system_state"].as_bool(), Some(true));

    let unconfirmed_database = temp.path().join("unconfirmed-history.db");
    let unconfirmed_database_text = unconfirmed_database.display().to_string();
    let (exit, error) = cli_error(
        &[
            "tools",
            "launch",
            "--id",
            "fixture-tool",
            "--database",
            &unconfirmed_database_text,
        ],
        &custom_store,
    );
    assert_eq!(exit, 3);
    assert_eq!(error["error"]["class"].as_str(), Some("approval_required"));
    assert!(
        !unconfirmed_database.exists(),
        "confirmation failure must occur before history database creation"
    );
    std::thread::sleep(std::time::Duration::from_millis(250));
    assert!(
        !launch_marker.exists(),
        "an unconfirmed state-changing custom tool must not start"
    );

    let (exit, error) = cli_error(&["tools", "remove", "--id", "fixture-tool"], &custom_store);
    assert_eq!(exit, 3);
    assert_eq!(error["error"]["class"].as_str(), Some("approval_required"));
    let removed = cli_json(
        &["tools", "remove", "--id", "fixture-tool", "--confirm"],
        &custom_store,
    );
    assert_eq!(removed["status"].as_str(), Some("removed"));
    let list = cli_json(&["tools", "list", "--match", "fixture*"], &custom_store);
    assert!(
        !list
            .as_array()
            .unwrap()
            .iter()
            .any(|row| row["id"].as_str() == Some("fixture-tool"))
    );
}

#[test]
fn missing_tool_stays_visible_and_cannot_create_history() {
    let temp = tempfile::tempdir().unwrap();
    let custom_store = unused_custom_store(&temp);
    let missing = temp.path().join("missing.exe");
    let database = temp.path().join("history.db");
    cli_json(
        &[
            "tools",
            "add",
            "--id",
            "missing-tool",
            "--name",
            "Absent",
            "--program",
            missing.to_str().unwrap(),
        ],
        &custom_store,
    );
    let list = cli_json(&["tools", "list", "--match", "missing-*"], &custom_store);
    assert_eq!(list.as_array().unwrap().len(), 1);
    assert_eq!(list[0]["available"], false);
    assert!(
        list[0]["availability_detail"]
            .as_str()
            .unwrap()
            .contains("not found")
    );
    let (exit, error) = cli_error(
        &[
            "tools",
            "launch",
            "--id",
            "missing-tool",
            "--confirm-state-change",
            "--database",
            database.to_str().unwrap(),
        ],
        &custom_store,
    );
    assert_eq!(exit, 5);
    assert_eq!(error["error"]["class"], "blocked_by_state");
    assert!(!database.exists());
    assert!(!missing.exists());
}

#[test]
fn check_disk_dry_run_defaults_read_only_and_repair_requires_explicit_volume() {
    let temp = tempfile::tempdir().unwrap();
    let custom_store = unused_custom_store(&temp);

    let read_only = cli_json(
        &["tools", "launch", "--id", "check-disk", "--dry-run"],
        &custom_store,
    );
    assert_eq!(read_only["dry_run"].as_bool(), Some(true));
    assert_eq!(
        read_only["invocation"]["changes_system_state"].as_bool(),
        Some(false)
    );
    assert_eq!(
        read_only["invocation"]["confirmation_required"].as_bool(),
        Some(false)
    );
    assert!(
        read_only["invocation"]["arguments"]
            .as_array()
            .unwrap()
            .is_empty()
    );

    let repair = cli_json(
        &[
            "tools",
            "launch",
            "--id",
            "check-disk",
            "--dry-run",
            "--check-disk-volume",
            "d:",
            "--check-disk-mode",
            "repair",
        ],
        &custom_store,
    );
    let arguments = repair["invocation"]["arguments"]
        .as_array()
        .unwrap()
        .iter()
        .filter_map(|argument| argument.as_str())
        .collect::<Vec<_>>();
    assert_eq!(arguments, vec!["D:", "/f"]);
    for id in ["check-disk", "system-file-checker"] {
        let (exit, error) = cli_error(
            &[
                "tools",
                "launch",
                "--id",
                id,
                "--dry-run",
                "--check-disk-mode",
                "repair",
            ],
            &custom_store,
        );
        assert_eq!(exit, 4);
        assert_eq!(error["error"]["class"], "target_invalid");
    }
    assert_eq!(
        repair["invocation"]["changes_system_state"].as_bool(),
        Some(true)
    );
    assert_eq!(
        repair["invocation"]["confirmation_required"].as_bool(),
        Some(true)
    );

    let (exit, error) = cli_error(
        &[
            "tools",
            "launch",
            "--id",
            "check-disk",
            "--dry-run",
            "--check-disk-volume",
            "not-a-volume",
        ],
        &custom_store,
    );
    assert_eq!(exit, 4);
    assert_eq!(error["error"]["class"].as_str(), Some("target_invalid"));
}

#[test]
fn unknown_tool_is_typed_target_invalid_and_matrix_probe_is_recorded() {
    let temp = tempfile::tempdir().unwrap();
    let custom_store = unused_custom_store(&temp);
    let (exit, error) = cli_error(
        &["tools", "launch", "--id", "not-a-real-tool", "--dry-run"],
        &custom_store,
    );
    assert_eq!(exit, 4);
    assert_eq!(error["error"]["class"].as_str(), Some("target_invalid"));

    let rejected_matrix_path = temp.path().join("unknown-probe.json");
    let rejected_matrix_path_text = rejected_matrix_path.display().to_string();
    let (exit, error) = cli_error(
        &[
            "tools",
            "matrix",
            "--output",
            &rejected_matrix_path_text,
            "--probe",
            "not-a-real-tool",
        ],
        &custom_store,
    );
    assert_eq!(exit, 4);
    assert_eq!(error["error"]["class"].as_str(), Some("target_invalid"));
    assert!(!rejected_matrix_path.exists());

    let output_path = temp.path().join("probe-matrix.json");
    let output_path_text = output_path.display().to_string();
    let database = temp.path().join("probe-history.db");
    let database_text = database.display().to_string();
    let (exit, _) = cli_error(
        &[
            "tools",
            "matrix",
            "--output",
            &database_text,
            "--database",
            &database_text,
        ],
        &custom_store,
    );
    assert_eq!(exit, 4);
    assert!(!database.exists());
    let (exit, _) = cli_error(
        &[
            "tools",
            "matrix",
            "--output",
            &database_text,
            "--database",
            &database_text,
            "--probe",
            "system-restore",
        ],
        &custom_store,
    );
    assert_eq!(exit, 4);
    assert!(!database.exists());
    let output = cli_output(
        &[
            "tools",
            "matrix",
            "--output",
            &output_path_text,
            "--database",
            &database_text,
            "--probe",
            "check-disk",
            "--probe",
            "check-disk",
            "--check-disk-volume",
            "d:",
            "--check-disk-mode",
            "repair-scan-bad-sectors",
        ],
        &custom_store,
    );
    assert!(
        output.status.success(),
        "probe matrix failed: stdout={}\nstderr={}",
        String::from_utf8_lossy(&output.stdout),
        String::from_utf8_lossy(&output.stderr)
    );
    let matrix: serde_json::Value =
        serde_json::from_slice(&std::fs::read(&output_path).unwrap()).expect("probe matrix JSON");
    assert_eq!(matrix["summary"]["launch_probe_records"].as_u64(), Some(1));
    assert!(database.is_file());
    assert_eq!(matrix["summary"]["repair_completions"].as_u64(), Some(0));
    let row = matrix["tools"]
        .as_array()
        .unwrap()
        .iter()
        .find(|row| row["id"] == "check-disk")
        .unwrap();
    assert_eq!(matrix["summary"]["launch_probes_attempted"], 0);
    assert_eq!(matrix["summary"]["launch_probe_skipped"], 1);
    assert!(row["launch_process_id"].is_null());
    assert_eq!(
        row["probe_invocation"]["arguments"],
        serde_json::json!(["D:", "/r"])
    );
    assert_eq!(row["probe_invocation"]["confirmation_required"], true);
    assert_eq!(
        row["launch_result"],
        if row["available"] == true {
            "skipped_confirmation_required"
        } else {
            "skipped_unavailable"
        }
    );
}

#[test]
fn malformed_custom_tool_store_is_explicit_and_builtin_launch_degrades() {
    let temp = tempfile::tempdir().unwrap();
    let custom_store = unused_custom_store(&temp);
    std::fs::write(
        &custom_store,
        r#"{
  "schema_version": 1,
  "tools": [
    {
      "id": "bad-tool",
      "name": "Bad Tool",
      "program": "relative/bad.exe",
      "arguments": [],
      "changes_system_state": false,
      "description": "malformed fixture"
    }
  ]
}
"#,
    )
    .unwrap();

    let (exit, error) = cli_error(&["tools", "list"], &custom_store);
    assert_eq!(exit, 1);
    assert_eq!(
        error["error"]["class"].as_str(),
        Some("operational_failure")
    );
    let message = error["error"]["message"].as_str().unwrap_or_default();
    assert!(message.contains("custom Windows tools"));
    assert!(message.contains("absolute drive or UNC path"));

    let rejected_matrix = temp.path().join("rejected-probe-matrix.json");
    let rejected_matrix_text = rejected_matrix.display().to_string();
    let rejected_probe_database = temp.path().join("rejected-probe-history.db");
    let rejected_probe_database_text = rejected_probe_database.display().to_string();
    let (exit, error) = cli_error(
        &[
            "tools",
            "matrix",
            "--output",
            &rejected_matrix_text,
            "--database",
            &rejected_probe_database_text,
            "--probe",
            "system-restore",
        ],
        &custom_store,
    );
    assert_eq!(exit, 1);
    assert_eq!(
        error["error"]["class"].as_str(),
        Some("operational_failure")
    );
    assert!(!rejected_matrix.exists());
    assert!(
        !rejected_probe_database.exists(),
        "strict matrix inventory failure must happen before journaling or probing"
    );

    // Built-ins still reach the availability/consent gate with a broken store.
    let (exit, error) = cli_error(
        &[
            "tools",
            "launch",
            "--id",
            "system-restore",
            "--database",
            &rejected_probe_database_text,
        ],
        &custom_store,
    );
    assert!(matches!(exit, 3 | 5), "{error}");
    assert!(!rejected_probe_database.exists());
}
