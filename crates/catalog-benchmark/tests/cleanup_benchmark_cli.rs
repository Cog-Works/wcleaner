use std::path::Path;
use std::process::Output;

use serde_json::{Value, json};

fn write_json(path: &Path, value: &Value) {
    if let Some(parent) = path.parent() {
        std::fs::create_dir_all(parent).expect("create JSON parent");
    }
    std::fs::write(
        path,
        serde_json::to_vec_pretty(value).expect("serialize JSON"),
    )
    .expect("write JSON");
}

fn observation(
    case_id: &str,
    target_id: &str,
    tier: &str,
    version: &str,
    expected_residual_count: usize,
    actual_residual_count: usize,
) -> Value {
    json!({
        "case_id": case_id,
        "target_id": target_id,
        "tier": tier,
        "version": version,
        "expected_residual_count": expected_residual_count,
        "actual_residual_count": actual_residual_count,
    })
}

fn observation_set(observations: Vec<Value>) -> Value {
    json!({
        "schema_version": 1,
        "observations": observations,
    })
}

fn run_cli(args: &[&str]) -> Output {
    std::process::Command::new(env!("CARGO_BIN_EXE_wcleaner-catalog-benchmark"))
        .args(args)
        .output()
        .expect("run catalog benchmark CLI")
}

fn read_json(path: &Path) -> Value {
    serde_json::from_slice(&std::fs::read(path).expect("read JSON")).expect("parse JSON")
}

fn evaluate_cleanup(observations: &Path, output: &Path, extra_args: &[&str]) -> Output {
    let mut args = vec![
        "evaluate-cleanup",
        "--observations",
        observations.to_str().expect("UTF-8 observations path"),
        "--output",
        output.to_str().expect("UTF-8 output path"),
    ];
    args.extend_from_slice(extra_args);
    run_cli(&args)
}

#[test]
fn evaluate_cleanup_end_to_end_reports_versions_and_long_tail() {
    let temp = tempfile::tempdir().expect("tempdir");
    let observations = temp.path().join("observations.json");
    let output = temp.path().join("cleanup-report.json");
    write_json(
        &observations,
        &observation_set(vec![
            observation("core-pass", "core-target", "core", "1.0", 2, 1),
            observation(
                "long-tail-fail",
                "long-tail-target",
                "long-tail",
                "2.0",
                0,
                2,
            ),
        ]),
    );

    let result = evaluate_cleanup(&observations, &output, &[]);
    assert!(
        result.status.success(),
        "evaluate-cleanup failed: {}",
        String::from_utf8_lossy(&result.stderr)
    );
    assert!(
        String::from_utf8_lossy(&result.stdout)
            .contains("cleanup benchmark: 1/2 passed, 0 regressions")
    );

    let report = read_json(&output);
    assert_eq!(report["schema_version"], 1);
    assert_eq!(report["benchmark"]["total_cases"], 2);
    assert_eq!(report["benchmark"]["passed_cases"], 1);
    assert_eq!(report["benchmark"]["pass_rate_basis_points"], 5_000);
    assert_eq!(report["benchmark"]["cases"][0]["case_id"], "core-pass");
    assert_eq!(report["benchmark"]["cases"][0]["passed"], true);
    assert_eq!(report["benchmark"]["cases"][1]["case_id"], "long-tail-fail");
    assert_eq!(report["benchmark"]["cases"][1]["passed"], false);
    assert_eq!(
        report["benchmark"]["failures"][0]["case_id"],
        "long-tail-fail"
    );
    assert_eq!(
        report["benchmark"]["per_version"],
        json!([
            {"version": "1.0", "total": 1, "passed": 1, "failed": 0},
            {"version": "2.0", "total": 1, "passed": 0, "failed": 1}
        ])
    );
    assert_eq!(
        report["benchmark"]["per_tier"],
        json!([
            {"tier": "core", "total": 1, "passed": 1, "failed": 0},
            {"tier": "long-tail", "total": 1, "passed": 0, "failed": 1}
        ])
    );
    assert_eq!(report["regressions"], json!([]));

    let gated_output = temp.path().join("cleanup-report-gated.json");
    let gated = evaluate_cleanup(&observations, &gated_output, &["--fail-on-cleanup-failure"]);
    assert!(
        !gated.status.success(),
        "cleanup failure gate unexpectedly succeeded"
    );
    assert!(
        String::from_utf8_lossy(&gated.stderr).contains("exceeded reference residual limits"),
        "unexpected gate stderr: {}",
        String::from_utf8_lossy(&gated.stderr)
    );
    assert!(
        gated_output.is_file(),
        "the complete report must be written before gate failure"
    );
}

#[test]
fn cleanup_regression_gate_reports_new_failures_and_missing_cases() {
    let temp = tempfile::tempdir().expect("tempdir");
    let baseline_observations = temp.path().join("baseline-observations.json");
    let current_observations = temp.path().join("current-observations.json");
    let baseline_report = temp.path().join("baseline-report.json");
    let current_report = temp.path().join("current-report.json");

    write_json(
        &baseline_observations,
        &observation_set(vec![
            observation("case-a", "target-a", "core", "1.0", 1, 0),
            observation("case-b", "target-b", "long-tail", "2.0", 0, 0),
        ]),
    );
    let baseline = evaluate_cleanup(&baseline_observations, &baseline_report, &[]);
    assert!(
        baseline.status.success(),
        "baseline evaluation failed: {}",
        String::from_utf8_lossy(&baseline.stderr)
    );

    write_json(
        &current_observations,
        &observation_set(vec![observation("case-a", "target-a", "core", "1.0", 1, 2)]),
    );
    let baseline_arg = baseline_report.to_str().expect("UTF-8 baseline path");
    let current = evaluate_cleanup(
        &current_observations,
        &current_report,
        &["--baseline", baseline_arg, "--fail-on-regression"],
    );
    assert!(
        !current.status.success(),
        "regression gate unexpectedly succeeded"
    );
    assert!(
        String::from_utf8_lossy(&current.stderr).contains("regression gate failed: 2 regressions"),
        "unexpected regression stderr: {}",
        String::from_utf8_lossy(&current.stderr)
    );

    let report = read_json(&current_report);
    let regressions = report["regressions"].as_array().expect("regression array");
    assert_eq!(regressions.len(), 2);
    assert_eq!(regressions[0]["case_id"], "case-a");
    assert_eq!(regressions[0]["kind"], "passed-to-failed");
    assert_eq!(regressions[0]["baseline_expected_residual_count"], 1);
    assert_eq!(regressions[0]["baseline_actual_residual_count"], 0);
    assert_eq!(regressions[0]["current_expected_residual_count"], 1);
    assert_eq!(regressions[0]["current_actual_residual_count"], 2);
    assert_eq!(regressions[1]["case_id"], "case-b");
    assert_eq!(regressions[1]["kind"], "missing-current-case");
    assert!(
        regressions[1]
            .get("current_expected_residual_count")
            .is_none(),
        "missing-current-case must not invent expected residuals"
    );
    assert!(
        regressions[1]
            .get("current_actual_residual_count")
            .is_none(),
        "missing-current-case must not invent actual residuals"
    );
}

#[test]
fn accept_cleanup_baseline_is_managed_and_regression_acceptance_is_explicit() {
    let temp = tempfile::tempdir().expect("tempdir");
    let baseline_observations = temp.path().join("baseline-observations.json");
    let current_observations = temp.path().join("current-observations.json");
    let baseline_report = temp.path().join("baseline-report.json");
    let regression_report = temp.path().join("regression-report.json");
    let managed_baseline = temp.path().join("managed").join("cleanup-baseline.json");

    write_json(
        &baseline_observations,
        &observation_set(vec![observation("case-a", "target-a", "core", "1.0", 1, 0)]),
    );
    let baseline = evaluate_cleanup(&baseline_observations, &baseline_report, &[]);
    assert!(
        baseline.status.success(),
        "baseline evaluation failed: {}",
        String::from_utf8_lossy(&baseline.stderr)
    );

    let report_arg = baseline_report.to_str().expect("UTF-8 report path");
    let managed_arg = managed_baseline.to_str().expect("UTF-8 baseline path");
    let accepted = run_cli(&[
        "accept-cleanup-baseline",
        "--report",
        report_arg,
        "--baseline",
        managed_arg,
    ]);
    assert!(
        accepted.status.success(),
        "clean baseline acceptance failed: {}",
        String::from_utf8_lossy(&accepted.stderr)
    );
    assert!(
        String::from_utf8_lossy(&accepted.stdout)
            .contains("cleanup benchmark baseline accepted: 1/1 passed, 0 regressions")
    );
    assert_eq!(read_json(&managed_baseline), read_json(&baseline_report));

    write_json(
        &current_observations,
        &observation_set(vec![observation("case-a", "target-a", "core", "1.0", 1, 2)]),
    );
    let regression = evaluate_cleanup(
        &current_observations,
        &regression_report,
        &["--baseline", report_arg],
    );
    assert!(
        regression.status.success(),
        "regression evaluation failed: {}",
        String::from_utf8_lossy(&regression.stderr)
    );

    let regression_arg = regression_report.to_str().expect("UTF-8 regression path");
    let before = read_json(&managed_baseline);
    let refused = run_cli(&[
        "accept-cleanup-baseline",
        "--report",
        regression_arg,
        "--baseline",
        managed_arg,
    ]);
    assert!(
        !refused.status.success(),
        "regression-bearing baseline was accepted without explicit approval"
    );
    assert!(
        String::from_utf8_lossy(&refused.stderr).contains("without --allow-regressions"),
        "unexpected refusal stderr: {}",
        String::from_utf8_lossy(&refused.stderr)
    );
    assert_eq!(
        read_json(&managed_baseline),
        before,
        "refused acceptance must preserve the prior baseline"
    );

    let tampered_report = temp.path().join("tampered-regression-report.json");
    let mut tampered = read_json(&regression_report);
    tampered["regressions"][0]["current_expected_residual_count"] = json!(0);
    write_json(&tampered_report, &tampered);
    let tampered_arg = tampered_report.to_str().expect("UTF-8 tampered path");
    let invalid = run_cli(&[
        "accept-cleanup-baseline",
        "--report",
        tampered_arg,
        "--baseline",
        managed_arg,
        "--allow-regressions",
    ]);
    assert!(
        !invalid.status.success(),
        "a regression inconsistent with current case evidence was accepted"
    );
    assert!(
        String::from_utf8_lossy(&invalid.stderr).contains("must match the current case evidence"),
        "unexpected tampered-report stderr: {}",
        String::from_utf8_lossy(&invalid.stderr)
    );
    assert_eq!(
        read_json(&managed_baseline),
        before,
        "invalid acceptance must preserve the prior baseline"
    );

    let explicit = run_cli(&[
        "accept-cleanup-baseline",
        "--report",
        regression_arg,
        "--baseline",
        managed_arg,
        "--allow-regressions",
    ]);
    assert!(
        explicit.status.success(),
        "explicit regression acceptance failed: {}",
        String::from_utf8_lossy(&explicit.stderr)
    );
    assert!(
        String::from_utf8_lossy(&explicit.stdout).contains("1 regressions explicitly accepted")
    );
    assert_eq!(read_json(&managed_baseline), read_json(&regression_report));
}

#[test]
fn evaluate_cleanup_rejects_empty_coverage_before_writing_a_report() {
    let temp = tempfile::tempdir().expect("tempdir");
    let observations = temp.path().join("empty-observations.json");
    let output = temp.path().join("empty-report.json");
    write_json(&observations, &observation_set(Vec::new()));

    let result = evaluate_cleanup(&observations, &output, &[]);
    assert!(
        !result.status.success(),
        "empty cleanup coverage unexpectedly passed validation"
    );
    assert!(
        String::from_utf8_lossy(&result.stderr).contains("must not be empty"),
        "unexpected empty-coverage stderr: {}",
        String::from_utf8_lossy(&result.stderr)
    );
    assert!(
        !output.exists(),
        "empty input must not produce a benchmark report"
    );
}

#[test]
fn evaluate_cleanup_rejects_duplicate_case_ids_before_writing_a_report() {
    let temp = tempfile::tempdir().expect("tempdir");
    let observations = temp.path().join("duplicate-observations.json");
    let output = temp.path().join("duplicate-report.json");
    write_json(
        &observations,
        &observation_set(vec![
            observation("duplicate", "target-a", "core", "1.0", 0, 0),
            observation("duplicate", "target-b", "long-tail", "2.0", 0, 0),
        ]),
    );

    let result = evaluate_cleanup(&observations, &output, &[]);
    assert!(
        !result.status.success(),
        "duplicate cleanup case IDs unexpectedly passed validation"
    );
    assert!(
        String::from_utf8_lossy(&result.stderr).contains("duplicate cleanup case id"),
        "unexpected validation stderr: {}",
        String::from_utf8_lossy(&result.stderr)
    );
    assert!(
        !output.exists(),
        "invalid input must not produce a benchmark report"
    );
}
