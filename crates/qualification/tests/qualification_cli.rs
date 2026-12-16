use std::path::Path;
use std::process::Output;

use serde_json::{Map, Value, json};

const DIMENSIONS: [&str; 7] = [
    "standard-user",
    "multiple-profiles",
    "low-disk",
    "offline",
    "reboot",
    "cancellation",
    "failure-injection",
];

fn write_json(path: &Path, value: &Value) {
    std::fs::write(
        path,
        serde_json::to_vec_pretty(value).expect("serialize test JSON"),
    )
    .expect("write test JSON");
}

fn read_json(path: &Path) -> Value {
    serde_json::from_slice(&std::fs::read(path).expect("read test JSON")).expect("parse test JSON")
}

fn coverage(default_state: &str, overrides: &[(&str, &str)]) -> Value {
    let mut coverage = Map::new();
    for dimension in DIMENSIONS {
        let state = overrides
            .iter()
            .find(|(candidate, _)| *candidate == dimension)
            .map(|(_, state)| *state)
            .unwrap_or(default_state);
        coverage.insert(dimension.to_string(), Value::String(state.to_string()));
    }
    Value::Object(coverage)
}

fn matrix_with_suites(platform_ids: &[&str], suites: Vec<Value>) -> Value {
    let platforms = platform_ids
        .iter()
        .map(|platform_id| {
            let architecture = if platform_id.ends_with("x86") {
                "x86"
            } else {
                "x64"
            };
            json!({
                "id": platform_id,
                "label": format!("Synthetic {platform_id}"),
                "family": "client",
                "legacy": true,
                "required_for_acceptance": true,
                "host_architecture": architecture,
                "product_name_contains": "Windows 7",
                "min_build_number": 7600,
                "max_build_number": 7601,
                "notes": "Synthetic qualification-matrix fixture; not real platform evidence.",
            })
        })
        .collect::<Vec<_>>();
    json!({
        "schema_version": 1,
        "matrix_id": "synthetic-qualification-matrix",
        "matrix_name": "Synthetic qualification matrix",
        "source": "crates/qualification/tests/qualification_cli.rs",
        "scenario_dimensions": DIMENSIONS.iter().map(|dimension| json!({
            "id": dimension,
            "label": dimension.replace('-', " "),
        })).collect::<Vec<_>>(),
        "platforms": platforms,
        "suites": suites,
    })
}

fn matrix(platform_ids: &[&str]) -> Value {
    matrix_with_suites(
        platform_ids,
        vec![json!({
            "id": "wc27-standard-uninstall",
            "title": "Standard uninstall MVP",
            "wc": "WC-27",
            "github_issue": 26,
            "destructive": true,
            "requires_performance_metrics": true,
            "rollback_expectation": "required",
        })],
    )
}

fn installer_matrix(platform_ids: &[&str]) -> Value {
    matrix_with_suites(
        platform_ids,
        vec![json!({
            "id": "wc73-installer-self-removal",
            "title": "Signed installer and self-removal",
            "wc": "WC-73",
            "github_issue": 55,
            "destructive": true,
            "requires_performance_metrics": true,
            "rollback_expectation": "not-applicable",
        })],
    )
}

fn passing_record() -> Value {
    let mut sources = Vec::new();
    let mut run = |name: &str| {
        let source = format!("synthetic://{name}");
        sources.push(source.clone());
        json!({
            "source_ref": source,
            "snapshot_id": "synthetic-pristine-snapshot-01",
            "elapsed_ms": 700,
            "detected_ids": ["owned-cache"],
            "selected_ids": ["owned-cache"],
            "removed_ids": ["owned-cache"],
            "restored_ids": ["owned-cache"],
            "cancelled_runs": 1,
            "cancellation_false_successes": 0,
        })
    };
    let comparison = json!({
        "installed_reference_version": "5.5.6",
        "recoverable_ids": ["owned-cache", "owned-preference"],
        "protected_ids": ["shared-runtime"],
        "safe": {"reference": run("ref-safe"), "candidate": run("app-safe")},
        "moderate": {"reference": run("ref-moderate"), "candidate": run("app-moderate")},
        "advanced": {"reference": run("ref-advanced"), "candidate": run("app-advanced")},
    });
    json!({
        "evidence_id": "synthetic-exact-pass",
        "suite_id": "wc27-standard-uninstall",
        "platform_id": "windows-7-x64",
        "result": "pass",
        "evidence_class": "resettable-vm",
        "platform_relationship": "exact",
        "observed_at_epoch_seconds": 1797379200,
        "observed_platform": {
            "product_name": "Synthetic Windows 7 x64",
            "build_number": 7601,
            "host_architecture": "x64",
            "process_architecture": "x64",
            "wow64": false,
        },
        "environment": {
            "resettable_vm": true,
            "snapshot_restored": true,
            "synthetic_data_only": true,
            "destructive_operations": true,
            "vm_instance_id": "synthetic-vm-win7-x64-01",
            "snapshot_id": "synthetic-pristine-snapshot-01",
        },
        "source_refs": sources,
        "standard_uninstall": comparison,
        "metrics": [
            {"name": "duration-ms", "kind": "performance", "value": 1250.5, "unit": "ms"},
            {"name": "peak-memory-bytes", "kind": "resource", "value": 1048576, "unit": "bytes"}
        ],
        "safety": {
            "protected_fixture_losses": 0,
            "negative_control_failures": 0,
            "expected_rollbacks": 3,
            "completed_rollbacks": 3,
            "cancellation_false_successes": 0,
        },
        "scenario_coverage": coverage("pass", &[]),
        "scenario_rationales": {},
        "tested_revision": "0123456789abcdef0123456789abcdef01234567",
        "notes": "Synthetic end-to-end fixture proving the evaluator contract; not machine qualification evidence.",
    })
}

fn installer_lifecycle() -> Value {
    let step_names = [
        "validate inputs and MSI database authoring",
        "preflight clean disposable state",
        "create synthetic backup-retention sentinel",
        "create valid synthetic settings",
        "install older MSI",
        "verify older installation",
        "register shell integration",
        "create real registry-hive backup",
        "upgrade to newer MSI",
        "verify upgraded installation and retention",
        "repair newer installation",
        "verify repaired installation",
        "uninstall newer MSI",
        "verify removal, retention, and no orphan process",
    ];
    let steps = step_names
        .iter()
        .map(|name| json!({"name": name, "status": "pass", "details": ""}))
        .collect::<Vec<_>>();
    let signature = json!({
        "status": "Valid",
        "status_message": "Signature verified.",
        "signer_thumbprint": "a".repeat(40),
        "signer_subject": "CN=WCleaner Test Certificate",
    });
    json!({
        "schema": 3,
        "generated_utc": "2026-12-16T00:00:00.0000000Z",
        "duration_ms": 120000,
        "os": "Microsoft Windows NT 6.1.7601.0",
        "os_build": 7601,
        "architecture": "x64",
        "plan_only": false,
        "older_msi": {
            "path": r"C:\lab\wcleaner-0.2.0.msi",
            "version": "0.2.0",
            "sha256": "a".repeat(64),
            "signature": signature,
        },
        "newer_msi": {
            "path": r"C:\lab\wcleaner-0.2.1.msi",
            "version": "0.2.1",
            "sha256": "b".repeat(64),
            "signature": signature,
        },
        "install_dir": r"C:\Program Files\WCleaner",
        "sentinel_path": r"C:\ProgramData\WCleaner\BackupVault\sentinel.txt",
        "sentinel_sha256": "c".repeat(64),
        "settings_sha256": "d".repeat(64),
        "settings_roundtrip_after_install": true,
        "settings_roundtrip_after_upgrade": true,
        "settings_roundtrip_after_repair": true,
        "shell_integration_key_paths": [
            r"HKCU\Software\Classes\*\shell\WCleaner.ForcedScan",
            r"HKCU\Software\Classes\Directory\shell\WCleaner.ForcedScan",
            r"HKCU\Software\Classes\exefile\shell\WCleaner.MonitorInstaller",
        ],
        "shell_integration_registration_verified": true,
        "shell_integration_upgrade_preserved": true,
        "shell_integration_repair_preserved": true,
        "shell_integration_absent_after_uninstall": true,
        "hive_backup_id": "0123456789abcdef",
        "hive_backup_manifest_sha256": "e".repeat(64),
        "hive_backup_artifact_count": 1,
        "steps": steps,
        "failures": [],
        "cleanup": [],
    })
}

fn installer_record() -> Value {
    let mut record = passing_record();
    record["evidence_id"] = json!("synthetic-installer-pass");
    record["suite_id"] = json!("wc73-installer-self-removal");
    record
        .as_object_mut()
        .expect("record object")
        .remove("standard_uninstall");
    record["installer_lifecycle"] = installer_lifecycle();
    record["notes"] =
        json!("Synthetic installer lifecycle fixture; not machine qualification evidence.");
    record
}

fn evidence_set(records: Vec<Value>) -> Value {
    json!({
        "schema_version": 1,
        "evidence_set_id": "synthetic-evidence",
        "title": "Synthetic qualification evidence",
        "generated_epoch_seconds": 1797379200,
        "records": records,
    })
}

fn run_cli(args: &[&str]) -> Output {
    std::process::Command::new(env!("CARGO_BIN_EXE_wcleaner-qualification"))
        .args(args)
        .output()
        .expect("run qualification CLI")
}

fn utf8(bytes: &[u8]) -> String {
    String::from_utf8_lossy(bytes).into_owned()
}

fn write_fixture(temp: &Path, matrix_value: &Value, evidence_value: &Value) -> (String, String) {
    let matrix = temp.join("matrix.json");
    let evidence = temp.join("evidence.json");
    write_json(&matrix, matrix_value);
    write_json(&evidence, evidence_value);
    (
        matrix.to_str().expect("UTF-8 matrix path").to_string(),
        evidence.to_str().expect("UTF-8 evidence path").to_string(),
    )
}

#[test]
fn evaluate_end_to_end_accepts_a_complete_exact_resettable_vm_cell() {
    let temp = tempfile::tempdir().expect("tempdir");
    let (matrix, evidence) = write_fixture(
        temp.path(),
        &matrix(&["windows-7-x64"]),
        &evidence_set(vec![passing_record()]),
    );

    let validate = run_cli(&["validate", "--matrix", &matrix, "--evidence", &evidence]);
    assert!(
        validate.status.success(),
        "validate failed: {}",
        utf8(&validate.stderr)
    );
    assert!(utf8(&validate.stdout).contains("1 evidence record"));

    let output_json = temp.path().join("report.json");
    let output_markdown = temp.path().join("report.md");
    let evaluate = run_cli(&[
        "evaluate",
        "--matrix",
        &matrix,
        "--evidence",
        &evidence,
        "--output-json",
        output_json.to_str().expect("UTF-8 JSON path"),
        "--output-markdown",
        output_markdown.to_str().expect("UTF-8 Markdown path"),
        "--now-epoch-seconds",
        "1797379201",
        "--release-revision",
        "0123456789abcdef0123456789abcdef01234567",
    ]);
    assert!(
        evaluate.status.success(),
        "evaluate failed: {}",
        utf8(&evaluate.stderr)
    );

    let report = read_json(&output_json);
    assert_eq!(report["schema_version"], 1);
    assert_eq!(report["summary"]["total_cells"], 1);
    assert_eq!(report["summary"]["pass_cells"], 1);
    assert_eq!(report["summary"]["expected_rollbacks"], 3);
    assert_eq!(report["summary"]["completed_rollbacks"], 3);
    assert_eq!(report["gates"]["acceptance_ready"], true);
    assert_eq!(report["cells"][0]["result"], "pass");
    assert_eq!(report["cells"][0]["gaps"], json!([]));

    let markdown = std::fs::read_to_string(&output_markdown).expect("read Markdown report");
    assert!(markdown.contains("Acceptance ready: **yes**"));
    assert!(markdown.contains("duration-ms"));
    assert!(markdown.contains("1250.5"));
    assert!(markdown.contains("Standard uninstall MVP"));
    assert_eq!(
        report["cells"][0]["standard_uninstall"],
        passing_record()["standard_uninstall"]
    );
    for level in ["Safe", "Moderate", "Advanced"] {
        for app in ["Revo Pro 5.5.6", "WCleaner"] {
            assert!(markdown.contains(&format!(
                "| {level} | {app} | 1 | 0 | 700 | 0 | 1 / 1 | 0 / 1 |"
            )));
        }
    }
}

#[test]
fn evaluate_writes_the_complete_report_before_failing_the_acceptance_gate() {
    let temp = tempfile::tempdir().expect("tempdir");
    let mut partial = passing_record();
    partial["evidence_id"] = json!("synthetic-unsafe-partial");
    partial["result"] = json!("partial");
    partial["standard_uninstall"] = Value::Null;
    partial["evidence_class"] = json!("persistent-validation-host");
    partial["platform_relationship"] = json!("surrogate");
    partial["environment"] = json!({
        "resettable_vm": false,
        "snapshot_restored": false,
        "synthetic_data_only": true,
        "destructive_operations": true,
    });
    partial["safety"] = json!({
        "protected_fixture_losses": 1,
        "negative_control_failures": 0,
        "expected_rollbacks": 1,
        "completed_rollbacks": 0,
        "cancellation_false_successes": 0,
    });
    partial["scenario_coverage"] = coverage("not-run", &[]);
    let (matrix, evidence) = write_fixture(
        temp.path(),
        &matrix(&["windows-7-x64", "windows-7-x86"]),
        &evidence_set(vec![partial]),
    );

    let output_json = temp.path().join("report.json");
    let output_markdown = temp.path().join("report.md");
    let evaluate = run_cli(&[
        "evaluate",
        "--matrix",
        &matrix,
        "--evidence",
        &evidence,
        "--output-json",
        output_json.to_str().expect("UTF-8 JSON path"),
        "--output-markdown",
        output_markdown.to_str().expect("UTF-8 Markdown path"),
        "--now-epoch-seconds",
        "1797379201",
    ]);
    assert!(
        !evaluate.status.success(),
        "unsafe incomplete qualification unexpectedly passed the gate"
    );
    assert!(
        utf8(&evaluate.stderr).contains("qualification acceptance gate failed"),
        "unexpected stderr: {}",
        utf8(&evaluate.stderr)
    );
    assert!(
        output_json.is_file(),
        "JSON report must survive gate failure"
    );
    assert!(
        output_markdown.is_file(),
        "Markdown report must survive gate failure"
    );

    let report = read_json(&output_json);
    assert_eq!(report["summary"]["total_cells"], 2);
    assert_eq!(report["summary"]["partial_cells"], 1);
    assert_eq!(report["summary"]["missing_cells"], 1);
    assert_eq!(report["summary"]["protected_fixture_losses"], 1);
    assert_eq!(report["gates"]["acceptance_ready"], false);
    assert_eq!(report["gates"]["zero_protected_fixture_loss"], false);
    assert_eq!(report["gates"]["complete_expected_rollback"], false);
    let missing = report["cells"]
        .as_array()
        .expect("cells array")
        .iter()
        .find(|cell| cell["result"] == "missing")
        .expect("missing cell");
    assert_eq!(missing["platform_id"], "windows-7-x86");
    assert_eq!(missing["gaps"], json!(["no evidence record published"]));

    let markdown = std::fs::read_to_string(&output_markdown).expect("read Markdown report");
    assert!(markdown.contains("partial (surrogate)"));
    assert!(markdown.contains("windows-7-x86"));
    assert!(markdown.contains("no evidence record published"));
}

#[test]
fn evaluate_rejects_pass_evidence_that_is_not_an_exact_resettable_vm_result() {
    let temp = tempfile::tempdir().expect("tempdir");
    let mut record = passing_record();
    record["platform_relationship"] = json!("surrogate");
    let (matrix, evidence) = write_fixture(
        temp.path(),
        &matrix(&["windows-7-x64"]),
        &evidence_set(vec![record]),
    );
    let output_json = temp.path().join("report.json");

    let evaluate = run_cli(&[
        "evaluate",
        "--matrix",
        &matrix,
        "--evidence",
        &evidence,
        "--output-json",
        output_json.to_str().expect("UTF-8 JSON path"),
    ]);
    assert!(!evaluate.status.success());
    let stderr = utf8(&evaluate.stderr);
    assert!(
        stderr.contains("pass result is inconsistent") && stderr.contains("exactly target"),
        "unexpected stderr: {stderr}"
    );
    assert!(
        !output_json.exists(),
        "invalid evidence must fail before a report is written"
    );
}

#[test]
fn evaluate_rejects_not_applicable_scenarios_without_rationales() {
    let temp = tempfile::tempdir().expect("tempdir");
    let mut record = passing_record();
    record["scenario_coverage"] = coverage("pass", &[("reboot", "not-applicable")]);
    let (matrix, evidence) = write_fixture(
        temp.path(),
        &matrix(&["windows-7-x64"]),
        &evidence_set(vec![record]),
    );
    let output_json = temp.path().join("report.json");

    let evaluate = run_cli(&[
        "evaluate",
        "--matrix",
        &matrix,
        "--evidence",
        &evidence,
        "--output-json",
        output_json.to_str().expect("UTF-8 JSON path"),
    ]);
    assert!(!evaluate.status.success());
    let stderr = utf8(&evaluate.stderr);
    assert!(
        stderr.contains("scenario `reboot` is not-applicable without an explicit rationale"),
        "unexpected stderr: {stderr}"
    );
}

#[test]
fn evaluate_rejects_pass_evidence_without_tested_revision_provenance() {
    let temp = tempfile::tempdir().expect("tempdir");
    let mut record = passing_record();
    record
        .as_object_mut()
        .expect("record object")
        .remove("tested_revision");
    let (matrix, evidence) = write_fixture(
        temp.path(),
        &matrix(&["windows-7-x64"]),
        &evidence_set(vec![record]),
    );
    let output_json = temp.path().join("report.json");

    let evaluate = run_cli(&[
        "evaluate",
        "--matrix",
        &matrix,
        "--evidence",
        &evidence,
        "--output-json",
        output_json.to_str().expect("UTF-8 JSON path"),
    ]);
    assert!(!evaluate.status.success());
    let stderr = utf8(&evaluate.stderr);
    assert!(
        stderr.contains("pass evidence must identify the tested source revision"),
        "unexpected stderr: {stderr}"
    );
}

#[test]
fn evaluate_rejects_duplicate_cell_records_across_evidence_sets() {
    let temp = tempfile::tempdir().expect("tempdir");
    let mut second_record = passing_record();
    second_record["evidence_id"] = json!("synthetic-exact-pass-duplicate");
    let first = temp.path().join("first-evidence.json");
    let second = temp.path().join("second-evidence.json");
    write_json(&first, &evidence_set(vec![passing_record()]));
    write_json(
        &second,
        &json!({
            "schema_version": 1,
            "evidence_set_id": "synthetic-evidence-second",
            "title": "Synthetic duplicate qualification evidence",
            "generated_epoch_seconds": 1797379200,
            "records": [second_record],
        }),
    );
    let matrix_path = temp.path().join("matrix.json");
    write_json(&matrix_path, &matrix(&["windows-7-x64"]));
    let output_json = temp.path().join("report.json");

    let evaluate = run_cli(&[
        "evaluate",
        "--matrix",
        matrix_path.to_str().expect("UTF-8 matrix path"),
        "--evidence",
        first.to_str().expect("UTF-8 first path"),
        "--evidence",
        second.to_str().expect("UTF-8 second path"),
        "--output-json",
        output_json.to_str().expect("UTF-8 JSON path"),
    ]);
    assert!(!evaluate.status.success());
    let stderr = utf8(&evaluate.stderr);
    assert!(
        stderr.contains("duplicate evidence for suite `wc27-standard-uninstall` on platform `windows-7-x64` across evidence sets"),
        "unexpected stderr: {stderr}"
    );
}

#[test]
fn evaluate_rejects_destructive_suite_pass_that_only_records_read_only_evidence() {
    let temp = tempfile::tempdir().expect("tempdir");
    let mut record = passing_record();
    record["environment"]["destructive_operations"] = json!(false);
    let (matrix, evidence) = write_fixture(
        temp.path(),
        &matrix(&["windows-7-x64"]),
        &evidence_set(vec![record]),
    );
    let output_json = temp.path().join("report.json");

    let evaluate = run_cli(&[
        "evaluate",
        "--matrix",
        &matrix,
        "--evidence",
        &evidence,
        "--output-json",
        output_json.to_str().expect("UTF-8 JSON path"),
    ]);
    assert!(!evaluate.status.success());
    let stderr = utf8(&evaluate.stderr);
    assert!(
        stderr.contains(
            "pass evidence for a destructive suite must explicitly record destructive operations"
        ),
        "unexpected stderr: {stderr}"
    );
}

#[test]
fn evaluate_rejects_pass_with_only_compatibility_inventory_metrics() {
    let temp = tempfile::tempdir().expect("tempdir");
    let mut record = passing_record();
    record["metrics"] = json!([
        {"name": "ordinary-imports", "kind": "compatibility", "value": 455, "unit": "count"}
    ]);
    let (matrix, evidence) = write_fixture(
        temp.path(),
        &matrix(&["windows-7-x64"]),
        &evidence_set(vec![record]),
    );
    let output_json = temp.path().join("report.json");

    let evaluate = run_cli(&[
        "evaluate",
        "--matrix",
        &matrix,
        "--evidence",
        &evidence,
        "--output-json",
        output_json.to_str().expect("UTF-8 JSON path"),
    ]);
    assert!(!evaluate.status.success());
    let stderr = utf8(&evaluate.stderr);
    assert!(
        stderr.contains("requires at least one published performance, resource, or scale metric"),
        "unexpected stderr: {stderr}"
    );
}

fn assert_invalid_observed_platform(mutate: impl FnOnce(&mut Value), expected_error: &str) {
    let temp = tempfile::tempdir().expect("tempdir");
    let mut record = passing_record();
    mutate(&mut record);
    let (matrix, evidence) = write_fixture(
        temp.path(),
        &matrix(&["windows-7-x64"]),
        &evidence_set(vec![record]),
    );
    let output_json = temp.path().join("report.json");

    let evaluate = run_cli(&[
        "evaluate",
        "--matrix",
        &matrix,
        "--evidence",
        &evidence,
        "--output-json",
        output_json.to_str().expect("UTF-8 JSON path"),
    ]);
    assert!(!evaluate.status.success());
    let stderr = utf8(&evaluate.stderr);
    assert!(
        stderr.contains(expected_error),
        "unexpected stderr: {stderr}"
    );
}

#[test]
fn evaluate_rejects_exact_pass_from_the_wrong_product_name() {
    assert_invalid_observed_platform(
        |record| {
            record["observed_platform"]["product_name"] = json!("Synthetic Windows 10 Pro");
        },
        "does not match platform expectation",
    );
}

#[test]
fn evaluate_rejects_exact_pass_from_the_wrong_os_build() {
    assert_invalid_observed_platform(
        |record| {
            record["observed_platform"]["build_number"] = json!(19045);
        },
        "outside the accepted range",
    );
}

#[test]
fn evaluate_rejects_not_applicable_mandatory_irreversible_recovery_scenarios() {
    let temp = tempfile::tempdir().expect("tempdir");
    let mut matrix_value = matrix(&["windows-7-x64"]);
    matrix_value["suites"][0]["mandatory_scenarios"] = json!(["cancellation", "failure-injection"]);
    let mut record = passing_record();
    record["scenario_coverage"] = coverage(
        "pass",
        &[
            ("cancellation", "not-applicable"),
            ("failure-injection", "pass"),
        ],
    );
    record["scenario_rationales"] = json!({
        "cancellation": "Synthetic rationale that must not override the mandatory scenario."
    });
    let (matrix, evidence) = write_fixture(temp.path(), &matrix_value, &evidence_set(vec![record]));
    let output_json = temp.path().join("report.json");

    let evaluate = run_cli(&[
        "evaluate",
        "--matrix",
        &matrix,
        "--evidence",
        &evidence,
        "--output-json",
        output_json.to_str().expect("UTF-8 JSON path"),
    ]);
    assert!(!evaluate.status.success());
    let stderr = utf8(&evaluate.stderr);
    assert!(
        stderr.contains("mandatory scenario `cancellation` cannot be not-applicable"),
        "unexpected stderr: {stderr}"
    );
}

const REVISION_A: &str = "0123456789abcdef0123456789abcdef01234567";
const REVISION_B: &str = "89abcdef0123456789abcdef0123456789abcdef";

fn evaluate_fixture(
    temp: &Path,
    matrix_value: &Value,
    evidence_value: &Value,
    extra_args: &[&str],
) -> (Output, String) {
    let (matrix, evidence) = write_fixture(temp, matrix_value, evidence_value);
    let output_json = temp.join("report.json");
    let mut args = vec![
        "evaluate",
        "--matrix",
        &matrix,
        "--evidence",
        &evidence,
        "--output-json",
        output_json.to_str().expect("UTF-8 JSON path"),
    ];
    args.extend_from_slice(extra_args);
    (
        run_cli(&args),
        output_json.to_str().expect("UTF-8 JSON path").to_string(),
    )
}

#[test]
fn evaluate_rejects_mixed_tested_revisions_across_required_platforms() {
    let temp = tempfile::tempdir().expect("tempdir");
    let mut x86_record = passing_record();
    x86_record["evidence_id"] = json!("synthetic-exact-pass-x86");
    x86_record["platform_id"] = json!("windows-7-x86");
    x86_record["tested_revision"] = json!(REVISION_B);
    x86_record["observed_platform"]["product_name"] = json!("Synthetic Windows 7 x86");
    x86_record["observed_platform"]["host_architecture"] = json!("x86");
    x86_record["observed_platform"]["process_architecture"] = json!("x86");
    let (evaluate, output_json) = evaluate_fixture(
        temp.path(),
        &matrix(&["windows-7-x64", "windows-7-x86"]),
        &evidence_set(vec![passing_record(), x86_record]),
        &["--release-revision", REVISION_A],
    );

    assert!(!evaluate.status.success());
    let report = read_json(Path::new(&output_json));
    assert_eq!(report["release_revision"], REVISION_A);
    assert_eq!(report["gates"]["single_release_revision"], false);
    assert_eq!(report["gates"]["acceptance_ready"], false);
    let mismatched = report["cells"]
        .as_array()
        .expect("cells array")
        .iter()
        .find(|cell| cell["platform_id"] == "windows-7-x86")
        .expect("x86 cell");
    assert!(
        mismatched["gaps"]
            .as_array()
            .expect("gaps array")
            .iter()
            .any(|gap| gap
                .as_str()
                .is_some_and(|text| text.contains("does not match target release revision"))),
        "unexpected x86 gaps: {}",
        mismatched["gaps"]
    );
}

fn optional_legacy_matrix() -> Value {
    let mut matrix_value = matrix(&["windows-7-x64", "windows-7-x86"]);
    matrix_value["platforms"][1]["required_for_acceptance"] = json!(false);
    matrix_value
}

#[test]
fn evaluate_requires_dispositions_for_optional_legacy_cells_retained_in_matrix() {
    let temp = tempfile::tempdir().expect("tempdir");
    let (evaluate, output_json) = evaluate_fixture(
        temp.path(),
        &optional_legacy_matrix(),
        &evidence_set(vec![passing_record()]),
        &["--release-revision", REVISION_A],
    );

    assert!(!evaluate.status.success());
    let report = read_json(Path::new(&output_json));
    assert_eq!(report["gates"]["all_required_cells_passed"], true);
    assert_eq!(report["gates"]["explicit_legacy_results"], false);
    assert_eq!(report["gates"]["acceptance_ready"], false);
}

#[test]
fn evaluate_accepts_documented_waiver_for_optional_legacy_cell() {
    let temp = tempfile::tempdir().expect("tempdir");
    let mut waiver = passing_record();
    waiver["evidence_id"] = json!("synthetic-optional-legacy-waiver");
    waiver["platform_id"] = json!("windows-7-x86");
    waiver["result"] = json!("waived");
    waiver["standard_uninstall"] = Value::Null;
    waiver["evidence_class"] = json!("documentation");
    waiver["platform_relationship"] = json!("inferred");
    waiver["result_rationale"] =
        json!("Synthetic release-owner waiver proving optional legacy disposition handling.");
    waiver["environment"] = json!({
        "resettable_vm": false,
        "snapshot_restored": false,
        "synthetic_data_only": true,
        "destructive_operations": false,
    });
    waiver
        .as_object_mut()
        .expect("record object")
        .remove("observed_platform");
    let matrix_path = temp.path().join("matrix.json");
    write_json(&matrix_path, &optional_legacy_matrix());
    let evidence_path = temp.path().join("evidence.json");
    write_json(
        &evidence_path,
        &evidence_set(vec![passing_record(), waiver]),
    );
    let output_json = temp.path().join("report.json");
    let output_markdown = temp.path().join("report.md");

    let evaluate = run_cli(&[
        "evaluate",
        "--matrix",
        matrix_path.to_str().expect("UTF-8 matrix path"),
        "--evidence",
        evidence_path.to_str().expect("UTF-8 evidence path"),
        "--output-json",
        output_json.to_str().expect("UTF-8 JSON path"),
        "--output-markdown",
        output_markdown.to_str().expect("UTF-8 Markdown path"),
        "--release-revision",
        REVISION_A,
    ]);
    assert!(
        evaluate.status.success(),
        "evaluate failed: {}",
        utf8(&evaluate.stderr)
    );
    let report = read_json(&output_json);
    assert_eq!(report["gates"]["explicit_legacy_results"], true);
    assert_eq!(report["gates"]["acceptance_ready"], true);
    let markdown = std::fs::read_to_string(output_markdown).expect("read Markdown report");
    assert!(markdown.contains("Synthetic windows-7-x86"));
    assert!(markdown.contains("waived"));
}

fn reject_bad_standard_evidence(record: Value, expected_error: &str) {
    let temp = tempfile::tempdir().expect("tempdir");
    let (output, report_path) = evaluate_fixture(
        temp.path(),
        &matrix(&["windows-7-x64"]),
        &evidence_set(vec![record]),
        &["--no-gate"],
    );
    let stderr = utf8(&output.stderr);
    assert!(
        !output.status.success(),
        "accepted invalid WC-27: {expected_error}"
    );
    assert!(
        stderr.contains(expected_error),
        "unexpected stderr: {stderr}"
    );
    assert!(!Path::new(&report_path).exists());
}

#[test]
fn generic_totals_or_partial_levels_cannot_pass_as_a_differential() {
    let mut record = passing_record();
    record["standard_uninstall"] = Value::Null;
    reject_bad_standard_evidence(record, "requires paired Safe, Moderate and Advanced");
    for level in ["safe", "moderate", "advanced"] {
        let mut record = passing_record();
        record["standard_uninstall"]
            .as_object_mut()
            .unwrap()
            .remove(level);
        reject_bad_standard_evidence(record, &format!("missing field `{level}`"));
    }
}

#[test]
fn pass_rejects_unmatched_or_reused_measurements() {
    for (field, value, reason) in [
        (
            "/installed_reference_version",
            json!("Portable"),
            "installed Revo",
        ),
        (
            "/protected_ids",
            json!(["owned-cache"]),
            "distinct, nonempty",
        ),
        (
            "/moderate/reference/snapshot_id",
            json!("different-image"),
            "same pristine snapshot",
        ),
        (
            "/safe/candidate/snapshot_id",
            json!("different-image"),
            "same pristine snapshot",
        ),
        (
            "/advanced/candidate/source_ref",
            json!("synthetic://ref-safe"),
            "distinct cited run",
        ),
        (
            "/safe/reference/source_ref",
            json!("synthetic://unknown"),
            "distinct cited run",
        ),
        ("/safe/reference/elapsed_ms", json!(0), "positive latency"),
        (
            "/moderate/candidate/selected_ids",
            json!(["owned-cache", "owned-cache"]),
            "duplicate fixture ID",
        ),
    ] {
        let mut record = passing_record();
        *record["standard_uninstall"]
            .pointer_mut(field)
            .expect(field) = value;
        reject_bad_standard_evidence(record, reason);
    }
}

#[test]
fn aggregate_safety_cannot_mask_individual_standard_uninstall_failures() {
    for (field, value, reason) in [
        (
            "removed_ids",
            json!(["owned-cache", "shared-runtime"]),
            "protected fixture loss",
        ),
        ("selected_ids", json!(["owned-preference"]), "not detected"),
        ("selected_ids", json!([]), "exactly the selected"),
        ("restored_ids", json!([]), "exactly the selected"),
        ("restored_ids", json!(["owned-preference"]), "not removed"),
        ("cancelled_runs", json!(0), "valid cancellation"),
        (
            "cancellation_false_successes",
            json!(1),
            "cancelled run reported success",
        ),
    ] {
        let mut record = passing_record();
        record["standard_uninstall"]["advanced"]["candidate"][field] = value;
        reject_bad_standard_evidence(record, reason);
    }
    let mut record = passing_record();
    record["safety"]["expected_rollbacks"] = json!(1);
    record["safety"]["completed_rollbacks"] = json!(1);
    reject_bad_standard_evidence(record, "rollback totals omit");
    let mut record = passing_record();
    record["scenario_coverage"]["cancellation"] = json!("not-applicable");
    record["scenario_rationales"]["cancellation"] = json!("Synthetic excuse.");
    reject_bad_standard_evidence(record, "cancellation must be exercised");
}

#[test]
fn reference_is_a_comparator_not_the_source_of_truth() {
    let temp = tempfile::tempdir().expect("tempdir");
    let mut record = passing_record();
    let reference = &mut record["standard_uninstall"]["moderate"]["reference"];
    reference["selected_ids"] = json!(["owned-cache", "owned-preference", "shared-runtime"]);
    reference["detected_ids"] = reference["selected_ids"].clone();
    reference["removed_ids"] = reference["selected_ids"].clone();
    reference["elapsed_ms"] = json!(900);
    reference["cancellation_false_successes"] = json!(1);
    record["standard_uninstall"]["moderate"]["candidate"]["detected_ids"] =
        json!(["owned-cache", "owned-preference"]);
    let markdown = temp.path().join("differential.md");
    let (output, _) = evaluate_fixture(
        temp.path(),
        &matrix(&["windows-7-x64"]),
        &evidence_set(vec![record]),
        &[
            "--release-revision",
            REVISION_A,
            "--output-markdown",
            markdown.to_str().unwrap(),
        ],
    );
    assert!(output.status.success(), "{}", utf8(&output.stderr));
    let report = std::fs::read_to_string(markdown).unwrap();
    assert!(report.contains("| Moderate | Revo Pro 5.5.6 | 0 | 1 | 900 | 1 | 1 / 2 | 1 / 1 |"));
    assert!(report.contains("| Moderate | WCleaner | 0 | 0 | 700 | 0 | 1 / 1 | 0 / 1 |"));
}

fn reject_bad_installer_evidence(record: Value, expected_error: &str) {
    let temp = tempfile::tempdir().expect("tempdir");
    let (output, report_path) = evaluate_fixture(
        temp.path(),
        &installer_matrix(&["windows-7-x64"]),
        &evidence_set(vec![record]),
        &["--no-gate"],
    );
    let stderr = utf8(&output.stderr);
    assert!(
        !output.status.success(),
        "accepted invalid WC-73: {expected_error}"
    );
    assert!(
        stderr.contains(expected_error),
        "unexpected stderr: {stderr}"
    );
    assert!(!Path::new(&report_path).exists());
}

#[test]
fn evaluate_accepts_complete_installer_lifecycle_evidence() {
    let temp = tempfile::tempdir().expect("tempdir");
    let markdown = temp.path().join("installer.md");
    let (output, report_path) = evaluate_fixture(
        temp.path(),
        &installer_matrix(&["windows-7-x64"]),
        &evidence_set(vec![installer_record()]),
        &[
            "--release-revision",
            REVISION_A,
            "--output-markdown",
            markdown.to_str().expect("UTF-8 markdown path"),
        ],
    );
    assert!(output.status.success(), "{}", utf8(&output.stderr));
    let report = read_json(Path::new(&report_path));
    assert_eq!(report["gates"]["acceptance_ready"], true);
    assert_eq!(report["cells"][0]["result"], "pass");
    assert_eq!(
        report["cells"][0]["installer_lifecycle"]["older_msi"]["version"],
        "0.2.0"
    );
    assert_eq!(
        report["cells"][0]["installer_lifecycle"]["newer_msi"]["version"],
        "0.2.1"
    );
    let markdown = std::fs::read_to_string(markdown).expect("read markdown");
    assert!(markdown.contains("Installer lifecycle comparison"));
    assert!(markdown.contains("| 0.2.0 | 0.2.1 | 120000 | 14/14 | SHA-256 recorded | 3 round-trips, SHA-256 recorded | 1 artifact(s), manifest SHA-256 recorded | 3 verbs registered, preserved, absent after uninstall |"));
}

#[test]
fn installer_pass_requires_typed_signed_lifecycle_evidence() {
    let mut record = installer_record();
    record
        .as_object_mut()
        .expect("record object")
        .remove("installer_lifecycle");
    reject_bad_installer_evidence(
        record,
        "requires signed install, upgrade, repair, removal, and retention",
    );

    let mut record = installer_record();
    record["installer_lifecycle"]["plan_only"] = json!(true);
    reject_bad_installer_evidence(record, "plan-only harness run");

    let mut record = installer_record();
    record["installer_lifecycle"]["newer_msi"]["signature"]["status"] = json!("NotSigned");
    reject_bad_installer_evidence(record, "valid signature with signer identity");

    let mut record = installer_record();
    record["installer_lifecycle"]["os_build"] = json!(20348);
    reject_bad_installer_evidence(record, "must match the evidence record");
}

#[test]
fn installer_lifecycle_rejects_missing_or_failed_execution_steps() {
    let mut record = installer_record();
    let steps = record["installer_lifecycle"]["steps"]
        .as_array_mut()
        .expect("steps array");
    let uninstall_index = steps
        .iter()
        .position(|step| step["name"] == "uninstall newer MSI")
        .expect("uninstall step fixture");
    steps.remove(uninstall_index);
    reject_bad_installer_evidence(record, "`uninstall newer MSI` is missing or out of order");

    let mut record = installer_record();
    record["installer_lifecycle"]["steps"]
        .as_array_mut()
        .expect("steps array")
        .swap(4, 5);
    reject_bad_installer_evidence(
        record,
        "`verify older installation` is missing or out of order",
    );

    let mut record = installer_record();
    record["installer_lifecycle"]["steps"][4]["status"] = json!("fail");
    reject_bad_installer_evidence(record, "steps must be named and pass");

    let mut record = installer_record();
    record["installer_lifecycle"]["failures"] = json!(["upgrade failed"]);
    reject_bad_installer_evidence(record, "cannot contain harness failures");

    let mut record = installer_record();
    record["installer_lifecycle"]["cleanup"] = json!(["cleanup uninstall failed"]);
    reject_bad_installer_evidence(record, "cannot contain failed cleanup");
}

#[test]
fn installer_lifecycle_requires_structured_retention_evidence() {
    let mut record = installer_record();
    record["installer_lifecycle"]["schema"] = json!(2);
    reject_bad_installer_evidence(record, "must use schema 3");

    let mut record = installer_record();
    record["installer_lifecycle"]["settings_sha256"] = json!("not-a-sha256");
    reject_bad_installer_evidence(record, "sentinel, settings, and hive manifest hashes");

    let mut record = installer_record();
    record["installer_lifecycle"]["hive_backup_manifest_sha256"] = json!("not-a-sha256");
    reject_bad_installer_evidence(record, "sentinel, settings, and hive manifest hashes");

    let mut record = installer_record();
    record["installer_lifecycle"]["hive_backup_id"] = json!("short");
    reject_bad_installer_evidence(record, "16-hex hive backup ID");

    let mut record = installer_record();
    record["installer_lifecycle"]["hive_backup_artifact_count"] = json!(0);
    reject_bad_installer_evidence(record, "positive artifact count");
}

#[test]
fn installer_lifecycle_requires_settings_roundtrip_and_shell_self_removal() {
    let mut record = installer_record();
    record["installer_lifecycle"]["settings_roundtrip_after_upgrade"] = json!(false);
    reject_bad_installer_evidence(record, "settings evidence must round-trip");

    let mut record = installer_record();
    record["installer_lifecycle"]["shell_integration_key_paths"]
        .as_array_mut()
        .expect("shell key path array")
        .pop();
    reject_bad_installer_evidence(record, "exactly the three registered HKCU verb keys");

    let mut record = installer_record();
    record["installer_lifecycle"]["shell_integration_key_paths"][1] =
        json!(r"HKCU\Software\Classes\*\shell\OtherVerb");
    reject_bad_installer_evidence(record, "exactly the three registered HKCU verb keys");

    let mut record = installer_record();
    record["installer_lifecycle"]["shell_integration_registration_verified"] = json!(false);
    reject_bad_installer_evidence(record, "verify registration, upgrade/repair preservation");

    let mut record = installer_record();
    record["installer_lifecycle"]["shell_integration_absent_after_uninstall"] = json!(false);
    reject_bad_installer_evidence(record, "absence after uninstall");
}

#[test]
fn installer_lifecycle_requires_distinct_signed_package_versions() {
    let mut record = installer_record();
    record["installer_lifecycle"]["older_msi"]["version"] = json!("0.2.1");
    reject_bad_installer_evidence(record, "ascending version order");

    let mut record = installer_record();
    record["installer_lifecycle"]["older_msi"]["sha256"] = json!("not-a-sha256");
    reject_bad_installer_evidence(record, "SHA-256");

    let mut record = installer_record();
    record["installer_lifecycle"]["newer_msi"]["signature"]["signer_thumbprint"] =
        json!("bad-thumbprint");
    reject_bad_installer_evidence(record, "signer identity evidence");
}

#[test]
fn installer_lifecycle_is_only_valid_for_the_installer_suite() {
    let mut record = passing_record();
    record["installer_lifecycle"] = installer_lifecycle();
    let temp = tempfile::tempdir().expect("tempdir");
    let (output, _) = evaluate_fixture(
        temp.path(),
        &matrix(&["windows-7-x64"]),
        &evidence_set(vec![record]),
        &["--no-gate"],
    );
    let stderr = utf8(&output.stderr);
    assert!(!output.status.success());
    assert!(
        stderr.contains("installer_lifecycle is only valid for WC-73"),
        "unexpected stderr: {stderr}"
    );
}
