#![cfg(windows)]

use std::path::{Path, PathBuf};
use std::process::{Command, Output};

struct IsolatedEnv {
    vars: Vec<(&'static str, String)>,
    local_app_data: PathBuf,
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

fn isolated_env(temp: &tempfile::TempDir, name: &str) -> IsolatedEnv {
    let root = temp.path().join(name);
    let user_profile = canonical_fixture_path(&root.join("UserProfile"));
    let roaming_app_data = canonical_fixture_path(&user_profile.join(r"AppData\Roaming"));
    let local_app_data = canonical_fixture_path(&user_profile.join(r"AppData\Local"));
    let program_data = canonical_fixture_path(&root.join("ProgramData"));
    let program_files = canonical_fixture_path(&root.join("ProgramFiles"));
    let program_files_x86 = canonical_fixture_path(&root.join("ProgramFiles(x86)"));
    let public = canonical_fixture_path(&root.join("Public"));
    let temp_root = canonical_fixture_path(&root.join("Temp"));
    let vault = root.join("operation-backup-vault");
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
        local_app_data,
    }
}

fn cli_output(args: &[String], envs: &[(&str, String)]) -> Output {
    let mut command = Command::new(env!("CARGO_BIN_EXE_wcleaner-cli"));
    command.args(args);
    for (name, value) in envs {
        command.env(name, value);
    }
    command.output().unwrap()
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

fn cli_failure(args: &[String], envs: &[(&str, String)]) -> Output {
    let output = cli_output(args, envs);
    assert!(
        !output.status.success(),
        "CLI unexpectedly succeeded: status={:?}\nstdout={}\nstderr={}",
        output.status,
        String::from_utf8_lossy(&output.stdout),
        String::from_utf8_lossy(&output.stderr)
    );
    output
}

fn path_arg(path: &Path) -> String {
    path.display().to_string()
}

fn trace_file_record(
    sequence: u64,
    relative_path: &str,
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
            "0".repeat(64),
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
                requires_review: 0,
                blocked: 0,
                can_auto_apply: true,
            },
        },
    }
}

fn synthetic_trace_log(log_id: &str, display_name: &str) -> wcleaner_trace_library::TraceLog {
    trace_log_with_records(
        display_name,
        log_id,
        &format!("trace-{log_id}"),
        vec![
            trace_file_record(1, "WidgetCorp/Widget/settings.ini"),
            trace_file_record(2, "WidgetCorp/Widget/cache.dat"),
        ],
    )
}

fn write_archive(path: &Path, log: &wcleaner_trace_library::TraceLog) {
    std::fs::write(path, wcleaner_trace_library::encode_trace_log(log).unwrap()).unwrap();
}

fn trace_import_args(archive: &Path) -> Vec<String> {
    vec![
        "trace".into(),
        "import".into(),
        "--archive".into(),
        path_arg(archive),
    ]
}

fn trace_logs_args(query: Option<&str>) -> Vec<String> {
    let mut args = vec!["trace".into(), "logs".into()];
    if let Some(query) = query {
        args.push("--query".into());
        args.push(query.into());
    }
    args
}

fn log_list(env: &IsolatedEnv, query: Option<&str>) -> Vec<serde_json::Value> {
    cli_json(&trace_logs_args(query), &env.vars)
        .as_array()
        .unwrap()
        .clone()
}

fn export_args(log_id: &str, output: &Path, format_flag: Option<&str>) -> Vec<String> {
    let mut args = vec![
        "trace".into(),
        "export".into(),
        "--log-id".into(),
        log_id.into(),
        "--output".into(),
        path_arg(output),
    ];
    if let Some(flag) = format_flag {
        args.push(flag.into());
    }
    args
}

#[test]
fn trace_library_cli_manages_and_round_trips_logs_across_profile_roots() {
    let temp = tempfile::tempdir().unwrap();
    let first = isolated_env(&temp, "first-profile");
    let second = isolated_env(&temp, "second-profile");
    let log = synthetic_trace_log("widget-alpha-1", "Widget Alpha");
    let source_archive = temp.path().join("widget-alpha.wctrace.json");
    write_archive(&source_archive, &log);

    let imported = cli_json(&trace_import_args(&source_archive), &first.vars);
    assert_eq!(imported["log_id"], "widget-alpha-1");
    assert_eq!(imported["display_name"], "Widget Alpha");
    assert_eq!(imported["record_count"], 2);

    let logs = log_list(&first, None);
    assert_eq!(logs.len(), 1);
    assert_eq!(logs[0]["log_id"], "widget-alpha-1");
    assert_eq!(log_list(&first, Some("WIDGET-ALPHA-1-PRODUCT")).len(), 1);
    assert_eq!(log_list(&first, Some("1.0.0")).len(), 1);
    assert!(log_list(&first, Some("definitely-not-present")).is_empty());

    let renamed = cli_json(
        &[
            "trace".into(),
            "rename".into(),
            "--log-id".into(),
            "widget-alpha-1".into(),
            "--display-name".into(),
            "Widget Renamed".into(),
        ],
        &first.vars,
    );
    assert_eq!(renamed["display_name"], "Widget Renamed");
    assert_eq!(log_list(&first, Some("renamed")).len(), 1);

    let png_path = temp.path().join("trace-icon.png");
    std::fs::write(
        &png_path,
        [0x89, b'P', b'N', b'G', b'\r', b'\n', 0x1a, b'\n', 1],
    )
    .unwrap();
    let with_icon = cli_json(
        &[
            "trace".into(),
            "set-icon".into(),
            "--log-id".into(),
            "widget-alpha-1".into(),
            "--path".into(),
            path_arg(&png_path),
        ],
        &first.vars,
    );
    assert_eq!(with_icon["has_icon"], true);

    let json_export = temp.path().join("roundtrip.wctrace.json");
    let json_result = cli_json(
        &export_args("widget-alpha-1", &json_export, None),
        &first.vars,
    );
    assert_eq!(json_result["format"], "json");
    assert_eq!(json_result["zip"], false);
    assert!(std::fs::metadata(&json_export).unwrap().len() > 0);

    let zip_export = temp.path().join("roundtrip.zip");
    let zip_result = cli_json(
        &export_args("widget-alpha-1", &zip_export, Some("--zip")),
        &first.vars,
    );
    assert_eq!(zip_result["format"], "zip");
    assert_eq!(zip_result["zip"], true);
    let first_zip_bytes = std::fs::read(&zip_export).unwrap();
    assert!(!first_zip_bytes.is_empty());

    let text_export = temp.path().join("roundtrip.txt");
    let text_result = cli_json(
        &export_args("widget-alpha-1", &text_export, Some("--text")),
        &first.vars,
    );
    assert_eq!(text_result["format"], "text");
    assert_eq!(text_result["zip"], false);
    let text_report = String::from_utf8(std::fs::read(&text_export).unwrap()).unwrap();
    assert!(text_report.contains("Log: widget-alpha-1"));
    assert!(text_report.contains("Name: Widget Renamed"));
    assert!(text_report.contains("#1"));

    let html_export = temp.path().join("roundtrip.html");
    let html_result = cli_json(
        &export_args("widget-alpha-1", &html_export, Some("--html")),
        &first.vars,
    );
    assert_eq!(html_result["format"], "html");
    let html_report = String::from_utf8(std::fs::read(&html_export).unwrap()).unwrap();
    assert!(html_report.contains("<!doctype html>"));
    assert!(html_report.contains("Widget Renamed"));

    let conflicting_format = cli_failure(
        &export_args(
            "widget-alpha-1",
            &temp.path().join("conflict.out"),
            Some("--zip"),
        )
        .into_iter()
        .chain(Some("--text".into()))
        .collect::<Vec<_>>(),
        &first.vars,
    );
    assert!(
        String::from_utf8_lossy(&conflicting_format.stderr).contains("mutually exclusive")
            || String::from_utf8_lossy(&conflicting_format.stderr).contains("cannot be used")
    );

    let imported_second = cli_json(&trace_import_args(&zip_export), &second.vars);
    assert_eq!(imported_second["log_id"], "widget-alpha-1");
    assert_eq!(imported_second["display_name"], "Widget Renamed");
    assert_eq!(imported_second["has_icon"], true);
    let second_zip_export = temp.path().join("roundtrip-second.zip");
    cli_json(
        &export_args("widget-alpha-1", &second_zip_export, Some("--zip")),
        &second.vars,
    );
    assert_eq!(std::fs::read(&second_zip_export).unwrap(), first_zip_bytes);

    let third = isolated_env(&temp, "third-profile");
    let imported_json_third = cli_json(&trace_import_args(&json_export), &third.vars);
    assert_eq!(imported_json_third["log_id"], "widget-alpha-1");
    assert_eq!(imported_json_third["display_name"], "Widget Renamed");
    assert_eq!(imported_json_third["has_icon"], true);
    let third_json_export = temp.path().join("roundtrip-third.wctrace.json");
    cli_json(
        &export_args("widget-alpha-1", &third_json_export, None),
        &third.vars,
    );
    assert_eq!(
        std::fs::read(&third_json_export).unwrap(),
        std::fs::read(&json_export).unwrap()
    );

    let uppercase_zip = temp.path().join("ROUNDTRIP-COPY.ZIP");
    std::fs::copy(&zip_export, &uppercase_zip).unwrap();
    let fourth = isolated_env(&temp, "fourth-profile");
    let imported_uppercase_zip = cli_json(&trace_import_args(&uppercase_zip), &fourth.vars);
    assert_eq!(imported_uppercase_zip["log_id"], "widget-alpha-1");
    assert_eq!(imported_uppercase_zip["has_icon"], true);

    let delete_without_confirm = cli_failure(
        &[
            "trace".into(),
            "delete".into(),
            "--log-id".into(),
            "widget-alpha-1".into(),
        ],
        &first.vars,
    );
    assert!(String::from_utf8_lossy(&delete_without_confirm.stderr).contains("--confirm"));
    assert_eq!(log_list(&first, None).len(), 1);

    let cleared_icon = cli_json(
        &[
            "trace".into(),
            "clear-icon".into(),
            "--log-id".into(),
            "widget-alpha-1".into(),
        ],
        &first.vars,
    );
    assert_eq!(cleared_icon["has_icon"], false);

    let deleted = cli_json(
        &[
            "trace".into(),
            "delete".into(),
            "--log-id".into(),
            "widget-alpha-1".into(),
            "--confirm".into(),
        ],
        &first.vars,
    );
    assert_eq!(deleted["deleted"], true);
    assert!(log_list(&first, None).is_empty());

    let reimported_zip = cli_json(&trace_import_args(&zip_export), &first.vars);
    assert_eq!(reimported_zip["log_id"], "widget-alpha-1");
    assert_eq!(reimported_zip["has_icon"], true);
}

#[test]
fn trace_import_rejects_malformed_conflicting_out_of_scope_and_oversized_archives() {
    let temp = tempfile::tempdir().unwrap();
    let env = isolated_env(&temp, "validation-profile");
    let valid = synthetic_trace_log("validated-log", "Validated Log");
    let valid_archive = temp.path().join("validated.wctrace.json");
    write_archive(&valid_archive, &valid);
    cli_json(&trace_import_args(&valid_archive), &env.vars);

    let mut conflicting = valid.clone();
    conflicting.display_name = "Conflicting Validated Log".into();
    let conflict_archive = temp.path().join("conflicting.wctrace.json");
    write_archive(&conflict_archive, &conflicting);
    let conflict_output = cli_failure(&trace_import_args(&conflict_archive), &env.vars);
    assert!(
        String::from_utf8_lossy(&conflict_output.stderr)
            .contains("already exists with different content")
    );

    let malformed_archive = temp.path().join("malformed.wctrace.json");
    std::fs::write(&malformed_archive, b"this is not a trace archive").unwrap();
    let malformed_output = cli_failure(&trace_import_args(&malformed_archive), &env.vars);
    assert!(!String::from_utf8_lossy(&malformed_output.stderr).is_empty());

    let oversized_icon = temp.path().join("oversized-icon.png");
    std::fs::write(
        &oversized_icon,
        vec![0_u8; wcleaner_trace_library::MAX_TRACE_ICON_BYTES + 1],
    )
    .unwrap();
    let icon_output = cli_failure(
        &[
            "trace".into(),
            "set-icon".into(),
            "--log-id".into(),
            "validated-log".into(),
            "--path".into(),
            path_arg(&oversized_icon),
        ],
        &env.vars,
    );
    assert!(String::from_utf8_lossy(&icon_output.stderr).contains("at most 256 KiB"));

    let mut out_of_scope = valid.clone();
    out_of_scope.log_id = "out-of-scope-log".into();
    out_of_scope.normalized_trace.trace_id = "trace-out-of-scope".into();
    for record in &mut out_of_scope.normalized_trace.records {
        if let wcleaner_tracing::NormalizedTarget::File { path, .. } = &mut record.target {
            path.scope = wcleaner_tracing::TracePathScope::Unmapped;
        }
    }
    let out_of_scope_archive = temp.path().join("out-of-scope.wctrace.json");
    std::fs::write(
        &out_of_scope_archive,
        serde_json::to_vec_pretty(&out_of_scope).unwrap(),
    )
    .unwrap();
    let out_of_scope_output = cli_failure(&trace_import_args(&out_of_scope_archive), &env.vars);
    assert!(String::from_utf8_lossy(&out_of_scope_output.stderr).contains("scoped portable path"));

    let oversized_archive = temp.path().join("oversized.wctrace.json");
    std::fs::write(
        &oversized_archive,
        vec![0_u8; wcleaner_trace_library::MAX_TRACE_ARCHIVE_BYTES as usize + 1],
    )
    .unwrap();
    let oversized_output = cli_failure(&trace_import_args(&oversized_archive), &env.vars);
    assert!(String::from_utf8_lossy(&oversized_output.stderr).contains("byte archive size limit"));

    let library_root = env.local_app_data.join("WCleaner").join("TraceLibrary");
    let oversized_installed = library_root.join("oversized-installed.wctrace.json");
    std::fs::write(
        &oversized_installed,
        vec![0_u8; wcleaner_trace_library::MAX_TRACE_ARCHIVE_BYTES as usize + 1],
    )
    .unwrap();
    let installed_output = cli_failure(&trace_logs_args(None), &env.vars);
    assert!(String::from_utf8_lossy(&installed_output.stderr).contains("archive exceeds"));
    std::fs::remove_file(&oversized_installed).unwrap();

    let logs = log_list(&env, None);
    assert_eq!(logs.len(), 1);
    assert_eq!(logs[0]["log_id"], "validated-log");
    assert_eq!(logs[0]["display_name"], "Validated Log");
    assert!(!library_root.join("out-of-scope-log.wctrace.json").exists());
}
