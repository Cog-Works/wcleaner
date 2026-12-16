use std::path::{Path, PathBuf};
use std::process::Output;

use serde_json::{Map, Value, json};
use wcleaner_catalog_benchmark::{
    AcquisitionChannel, BENCHMARK_RUN_SCHEMA_VERSION, CLEANUP_BENCHMARK_RUN_SCHEMA_VERSION,
    CleanupBenchmarkReport, CleanupBenchmarkRun, CleanupCaseResult, CleanupTierStats,
    CleanupVersionStats, ComparisonCorpus, ComparisonTarget, CorpusTier, MatchBenchmarkReport,
    MatchBenchmarkRun, MatchCaseResult, MatchOutcomeKind, MatchTierStats, MatchVersionStats,
    ReferenceVariant,
};
use wcleaner_catalog_matching::MatchRecommendation;
use wcleaner_tracing::TraceArchitecture;

const TARGET_COUNT: usize = 50;
const REFERENCE_VARIANT_COUNT: usize = TARGET_COUNT + 1;

type ValidationCase = (&'static str, fn(&mut Value), &'static str);

struct FixturePaths {
    matrix: PathBuf,
    input: PathBuf,
    json_output: PathBuf,
    markdown_output: PathBuf,
}

fn write_json<T: serde::Serialize>(path: &Path, value: &T) {
    let mut bytes = serde_json::to_vec_pretty(value).expect("serialize test JSON");
    bytes.push(b'\n');
    std::fs::write(path, bytes).expect("write test JSON");
}

fn read_json(path: &Path) -> Value {
    serde_json::from_slice(&std::fs::read(path).expect("read test JSON")).expect("parse test JSON")
}

fn write_matrix(path: &Path, include_conflict_row: bool) {
    let mut text = String::from(
        "test_id\tmodule\treference_version\tplatform\treproducible_input\texpected_result\tevidence_state\tevidence_source\tgap_or_issue\n",
    );
    for test_id in ["RP-001", "RP-002"] {
        text.push_str(&format!(
            "{test_id}\tsynthetic-module\t5.5.6\tWindows 10/11 x64\tSynthetic fixture input\tSynthetic expected result\tmanual-derived-unverified\tsynthetic manual\tWC-78\n"
        ));
    }
    if include_conflict_row {
        text.push_str(
            "RP-003\tsynthetic-module\t5.5.6\tWindows 10/11 x64\tSynthetic conflicting manual input\tSynthetic expected result\tmanual-conflict-recorded\tsynthetic manual conflict\tWC-78\n",
        );
    }
    std::fs::write(path, text).expect("write matrix fixture");
}

fn write_catalog_inputs(root: &Path, correct_match: bool, passing_cleanup: bool) {
    let entries = (0..TARGET_COUNT)
        .map(|index| ComparisonTarget {
            target_id: format!("target-{index:02}"),
            product_name: format!("Synthetic Target {index:02}"),
            publisher: "Synthetic Publisher".into(),
            category: format!("category-{}", index % 8),
            tier: if index < 10 {
                CorpusTier::LongTail
            } else if index < 20 {
                CorpusTier::Extended
            } else {
                CorpusTier::Core
            },
            reference_variants: if index == 0 {
                vec![
                    ReferenceVariant {
                        version_constraint: "1.0".into(),
                        locale: "en-US".into(),
                        architecture: TraceArchitecture::X64,
                        acquisition_channel: AcquisitionChannel::VendorArchive,
                    },
                    ReferenceVariant {
                        version_constraint: "2.0".into(),
                        locale: "en-US".into(),
                        architecture: TraceArchitecture::X64,
                        acquisition_channel: AcquisitionChannel::VendorArchive,
                    },
                ]
            } else {
                vec![ReferenceVariant {
                    version_constraint: "1.0".into(),
                    locale: "en-US".into(),
                    architecture: TraceArchitecture::X64,
                    acquisition_channel: AcquisitionChannel::VendorArchive,
                }]
            },
            rationale: "Synthetic comparison-corpus fixture; not real installer coverage.".into(),
        })
        .collect();
    let corpus = ComparisonCorpus {
        schema_version: 1,
        corpus_id: "synthetic-parity-audit-corpus".into(),
        generated_epoch_seconds: 1_800_000_000,
        entries,
    };
    write_json(&root.join("corpus.json"), &corpus);
    write_json(&root.join("match-report.json"), &match_run(correct_match));
    write_json(
        &root.join("cleanup-report.json"),
        &cleanup_run(passing_cleanup),
    );
}

fn match_run(correct: bool) -> MatchBenchmarkRun {
    let actual = if correct {
        MatchOutcomeKind::Exact
    } else {
        MatchOutcomeKind::NoMatch
    };
    let case = MatchCaseResult {
        case_id: "synthetic-match-case".into(),
        target_id: "target-49".into(),
        tier: CorpusTier::Core,
        version: "1.0".into(),
        expected: MatchOutcomeKind::Exact,
        actual,
        correct,
        false_positive: false,
        false_negative: !correct,
        recommendation: if correct {
            MatchRecommendation::UseCatalogTrace
        } else {
            MatchRecommendation::FallbackToLocalTraceOrForcedReview
        },
        explanations: vec!["synthetic benchmark fixture".into()],
    };
    MatchBenchmarkRun {
        schema_version: BENCHMARK_RUN_SCHEMA_VERSION,
        benchmark: MatchBenchmarkReport {
            total_cases: 1,
            correct_cases: usize::from(correct),
            false_positives: 0,
            false_negatives: usize::from(!correct),
            cases: vec![case],
            per_version: vec![MatchVersionStats {
                version: "1.0".into(),
                total: 1,
                correct: usize::from(correct),
                misses: usize::from(!correct),
                false_positives: 0,
                false_negatives: usize::from(!correct),
            }],
            per_tier: vec![MatchTierStats {
                tier: CorpusTier::Core,
                total: 1,
                correct: usize::from(correct),
                misses: usize::from(!correct),
            }],
        },
        regressions: vec![],
    }
}

fn cleanup_run(passed: bool) -> CleanupBenchmarkRun {
    let case = CleanupCaseResult {
        case_id: "synthetic-cleanup-case".into(),
        target_id: "target-49".into(),
        tier: CorpusTier::Core,
        version: "1.0".into(),
        expected_residual_count: 0,
        actual_residual_count: usize::from(!passed),
        passed,
    };
    CleanupBenchmarkRun {
        schema_version: CLEANUP_BENCHMARK_RUN_SCHEMA_VERSION,
        benchmark: CleanupBenchmarkReport {
            total_cases: 1,
            passed_cases: usize::from(passed),
            pass_rate_basis_points: if passed { 10_000 } else { 0 },
            cases: vec![case.clone()],
            failures: if passed {
                vec![]
            } else {
                vec![wcleaner_catalog_benchmark::CleanupFailure {
                    case_id: case.case_id.clone(),
                    target_id: case.target_id.clone(),
                    version: case.version.clone(),
                    expected_residual_count: case.expected_residual_count,
                    actual_residual_count: case.actual_residual_count,
                }]
            },
            per_version: vec![CleanupVersionStats {
                version: "1.0".into(),
                total: 1,
                passed: usize::from(passed),
                failed: usize::from(!passed),
            }],
            per_tier: vec![CleanupTierStats {
                tier: CorpusTier::Core,
                total: 1,
                passed: usize::from(passed),
                failed: usize::from(!passed),
            }],
        },
        regressions: vec![],
    }
}

fn verified_evidence(test_id: &str) -> Value {
    json!({
        "test_id": test_id,
        "status": "verified",
        "reference_version": "5.5.6",
        "matrix_platform": "Windows 10/11 x64",
        "os_product": "Synthetic Windows 11 Pro",
        "os_version": "10.0.22631",
        "architecture": "x64",
        "evidence_ref": format!("synthetic://reference-evidence/{test_id}"),
        "notes": "Synthetic end-to-end evidence fixture; not real reference-product evidence.",
    })
}

fn readiness(status: &str) -> Vec<Value> {
    [
        "dependencies",
        "signing",
        "privacy",
        "catalog-breadth",
        "support",
        "rollback",
    ]
    .iter()
    .map(|area| {
        json!({
            "area": area,
            "status": status,
            "evidence_refs": [format!("synthetic://readiness/{area}")],
            "notes": format!("Synthetic {area} readiness evidence."),
        })
    })
    .collect()
}

fn catalog_coverage_entries() -> Vec<Value> {
    let mut entries = (0..TARGET_COUNT)
        .map(|index| {
            json!({
                "target_id": format!("target-{index:02}"),
                "version_constraint": "1.0",
                "version": "1.0",
                "locale": "en-US",
                "architecture": "X64",
                "match_status": "correct-exact",
                "cleanup_status": "passed",
                "evidence_refs": [format!("synthetic://catalog-coverage/target-{index:02}/1.0")],
            })
        })
        .collect::<Vec<_>>();
    entries.push(json!({
        "target_id": "target-00",
        "version_constraint": "2.0",
        "version": "2.0",
        "locale": "en-US",
        "architecture": "X64",
        "match_status": "correct-exact",
        "cleanup_status": "passed",
        "evidence_refs": ["synthetic://catalog-coverage/target-00/2.0"],
    }));
    entries
}

fn complete_input() -> Value {
    json!({
        "schema_version": 1,
        "audit_id": "synthetic-parity-audit",
        "generated_date": "2026-12-16",
        "reference": {
            "product": "Revo Uninstaller Pro",
            "version": "5.5.6",
            "checked_date": "2026-12-16",
            "source_url": "https://www.revouninstaller.com/products/revo-uninstaller-pro/",
            "system_requirements": "Synthetic system-requirement fixture for Windows client and Server cells.",
        },
        "candidate_version": "0.2.0",
        "candidate_label": "synthetic-release-candidate",
        "row_evidence": [verified_evidence("RP-001"), verified_evidence("RP-002")],
        "required_platforms": [{
            "platform": "Synthetic Windows 11",
            "architecture": "x64",
            "notes": "Synthetic required platform cell.",
        }],
        "platform_results": [{
            "platform": "Synthetic Windows 11",
            "architecture": "x64",
            "status": "supported",
            "evidence_ref": "synthetic://platform-exact-resettable-vm",
            "notes": "Synthetic exact-platform evidence fixture.",
        }],
        "critical_defects": [{
            "id": "SYNTHETIC-RESOLVED-1",
            "summary": "Resolved synthetic critical defect.",
            "status": "resolved",
            "evidence_ref": "synthetic://critical-defect-fix",
        }],
        "readiness": readiness("ready"),
        "catalog": {
            "corpus_path": "corpus.json",
            "match_report_path": "match-report.json",
            "cleanup_report_path": "cleanup-report.json",
            "coverage": catalog_coverage_entries(),
            "freshness_evidence_refs": ["synthetic://catalog-freshness"],
            "notes": "Synthetic measured coverage fixture; not real installer coverage.",
        },
        "known_differences": [{
            "id": "SYNTHETIC-DIFFERENCE-1",
            "title": "Synthetic accepted intentional difference",
            "classification": "intentional-difference",
            "status": "accepted",
            "summary": "A deliberate difference outside the required behavioral checklist.",
            "impact": "Does not affect the synthetic parity rows.",
            "evidence_refs": ["synthetic://accepted-intentional-difference"],
        }],
    })
}

fn write_fixture(root: &Path, correct_match: bool, passing_cleanup: bool) -> FixturePaths {
    write_catalog_inputs(root, correct_match, passing_cleanup);
    let fixture = FixturePaths {
        matrix: root.join("matrix.tsv"),
        input: root.join("input.json"),
        json_output: root.join("out/report.json"),
        markdown_output: root.join("out/report.md"),
    };
    write_matrix(&fixture.matrix, false);
    write_json(&fixture.input, &complete_input());
    fixture
}

fn run_evaluate(root: &Path, fixture: &FixturePaths, no_gate: bool) -> Output {
    let mut command = std::process::Command::new(env!("CARGO_BIN_EXE_wcleaner-parity-audit"));
    command
        .arg("evaluate")
        .arg("--matrix")
        .arg(&fixture.matrix)
        .arg("--input")
        .arg(&fixture.input)
        .arg("--repo-root")
        .arg(root)
        .arg("--json-output")
        .arg(&fixture.json_output)
        .arg("--markdown-output")
        .arg(&fixture.markdown_output);
    if no_gate {
        command.arg("--no-gate");
    }
    command.output().expect("run parity audit CLI")
}

fn utf8(bytes: &[u8]) -> String {
    String::from_utf8_lossy(bytes).into_owned()
}

fn object_mut(value: &mut Value) -> &mut Map<String, Value> {
    value.as_object_mut().expect("JSON object")
}

#[test]
fn evaluate_end_to_end_approves_only_a_complete_synthetic_evidence_set() {
    let temp = tempfile::tempdir().expect("tempdir");
    let fixture = write_fixture(temp.path(), true, true);

    let output = run_evaluate(temp.path(), &fixture, false);
    assert!(
        output.status.success(),
        "complete synthetic audit failed: {}\n{}",
        utf8(&output.stdout),
        utf8(&output.stderr)
    );

    let report = read_json(&fixture.json_output);
    assert_eq!(report["schema_version"], 1);
    assert_eq!(report["decision"]["parity_claim"], "approved");
    assert_eq!(
        report["decision"]["release_decision"],
        "approve-parity-release-candidate"
    );
    assert_eq!(report["decision"]["blockers"], json!([]));
    assert_eq!(report["capability"]["total_rows"], 2);
    assert_eq!(report["capability"]["verified_rows"], 2);
    assert_eq!(report["platforms"]["supported_cells"], 1);
    assert_eq!(
        report["catalog"]["reference_variant_count"],
        REFERENCE_VARIANT_COUNT
    );
    assert_eq!(
        report["catalog"]["covered_variant_count"],
        REFERENCE_VARIANT_COUNT
    );
    assert_eq!(report["catalog"]["shortfalls"], json!([]));
    assert!(
        std::fs::read(&fixture.json_output)
            .expect("read JSON bytes")
            .ends_with(b"\n"),
        "JSON report must end with a newline for reproducible byte comparison"
    );

    let markdown = std::fs::read_to_string(&fixture.markdown_output).expect("read Markdown");
    assert!(markdown.contains("**Decision: approve parity release candidate.**"));
    assert!(markdown.contains("**Parity claim: approved.**"));
    assert!(markdown.contains("No blocking findings remain"));
    assert!(markdown.contains("Synthetic accepted intentional difference"));
}

#[test]
fn evaluate_end_to_end_writes_reports_before_failing_closed_on_acceptance_blockers() {
    let temp = tempfile::tempdir().expect("tempdir");
    let fixture = write_fixture(temp.path(), true, true);
    let mut input = complete_input();
    input["row_evidence"] = json!([{
        "test_id": "RP-001",
        "status": "unverified",
        "notes": "Implementation evidence exists but is not reference-verified.",
    }]);
    input["required_platforms"] = json!([
        {
            "platform": "Synthetic Windows 11",
            "architecture": "x64",
        },
        {
            "platform": "Synthetic Windows 7",
            "architecture": "x86",
        }
    ]);
    input["platform_results"] = json!([{
        "platform": "Synthetic Windows 11",
        "architecture": "x64",
        "status": "unsupported",
        "notes": "Synthetic unsupported platform result.",
    }]);
    input["critical_defects"] = json!([{
        "id": "SYNTHETIC-OPEN-1",
        "summary": "Open synthetic critical defect.",
        "status": "open",
    }]);
    input["readiness"][0]["status"] = json!("not-ready");
    input["readiness"][1]["status"] = json!("unverified");
    {
        let catalog = object_mut(&mut input["catalog"]);
        catalog.insert("coverage".into(), json!([]));
        catalog.insert("freshness_evidence_refs".into(), json!([]));
        catalog.remove("match_report_path");
        catalog.remove("cleanup_report_path");
    }
    input["known_differences"] = json!([{
        "id": "SYNTHETIC-GAP-1",
        "title": "Synthetic open documented gap",
        "classification": "documented-gap",
        "status": "open",
        "summary": "A required behavior is still a documented gap.",
        "impact": "Blocks the synthetic parity claim.",
        "evidence_refs": ["synthetic://open-documented-gap"],
    }]);
    write_json(&fixture.input, &input);

    let output = run_evaluate(temp.path(), &fixture, false);
    assert!(
        !output.status.success(),
        "blocked audit unexpectedly passed the default parity gate"
    );
    assert!(
        utf8(&output.stderr).contains("parity claim is blocked"),
        "unexpected stderr: {}",
        utf8(&output.stderr)
    );
    assert!(
        fixture.json_output.is_file(),
        "JSON report must survive the parity gate failure"
    );
    assert!(
        fixture.markdown_output.is_file(),
        "Markdown report must survive the parity gate failure"
    );

    let report = read_json(&fixture.json_output);
    assert_eq!(report["decision"]["parity_claim"], "blocked");
    assert_eq!(
        report["decision"]["release_decision"],
        "reject-parity-release-candidate"
    );
    let blocker_kinds = report["decision"]["blockers"]
        .as_array()
        .expect("blocker array")
        .iter()
        .map(|blocker| blocker["kind"].as_str().expect("blocker kind").to_string())
        .collect::<Vec<_>>();
    for expected in [
        "capability-evidence",
        "required-platform",
        "critical-defect",
        "readiness",
        "catalog-breadth",
        "known-difference",
    ] {
        assert!(
            blocker_kinds.iter().any(|kind| kind == expected),
            "missing {expected} blocker in {blocker_kinds:?}"
        );
    }
    assert_eq!(report["capability"]["blocked_rows"], 2);
    assert_eq!(report["platforms"]["blocked_cells"], 2);
    assert!(
        report["catalog"]["shortfalls"]
            .as_array()
            .expect("catalog shortfalls")
            .len()
            >= 3
    );

    let markdown = std::fs::read_to_string(&fixture.markdown_output).expect("read Markdown");
    assert!(markdown.contains("**Decision: reject parity release candidate.**"));
    assert!(markdown.contains("missing-evidence"));
    assert!(markdown.contains("Synthetic open documented gap"));

    let no_gate = run_evaluate(temp.path(), &fixture, true);
    assert!(
        no_gate.status.success(),
        "--no-gate must publish a blocked baseline without hiding its rejection: {}",
        utf8(&no_gate.stderr)
    );
    let baseline = read_json(&fixture.json_output);
    assert_eq!(baseline["decision"]["parity_claim"], "blocked");
}

#[test]
fn evaluate_end_to_end_blocks_catalog_shortfalls_even_when_variant_coverage_is_positive() {
    let temp = tempfile::tempdir().expect("tempdir");
    let fixture = write_fixture(temp.path(), false, false);

    let output = run_evaluate(temp.path(), &fixture, false);
    assert!(
        !output.status.success(),
        "failing catalog benchmarks unexpectedly passed"
    );
    let report = read_json(&fixture.json_output);
    assert_eq!(
        report["catalog"]["covered_variant_count"],
        REFERENCE_VARIANT_COUNT
    );
    let shortfalls = report["catalog"]["shortfalls"]
        .as_array()
        .expect("catalog shortfalls")
        .iter()
        .map(|value| value.as_str().expect("shortfall text").to_string())
        .collect::<Vec<_>>();
    assert!(
        shortfalls
            .iter()
            .any(|item| item.contains("match benchmark")),
        "missing match benchmark shortfall: {shortfalls:?}"
    );
    assert!(
        shortfalls
            .iter()
            .any(|item| item.contains("cleanup benchmark")),
        "missing cleanup benchmark shortfall: {shortfalls:?}"
    );
    assert!(
        report["decision"]["blockers"]
            .as_array()
            .expect("blockers")
            .iter()
            .any(|blocker| blocker["kind"] == "catalog-breadth")
    );
}

#[test]
fn evaluate_end_to_end_keeps_manual_conflicts_blocking_even_with_verified_shaped_input() {
    let temp = tempfile::tempdir().expect("tempdir");
    let fixture = write_fixture(temp.path(), true, true);
    write_matrix(&fixture.matrix, true);
    let mut input = complete_input();
    input["row_evidence"]
        .as_array_mut()
        .expect("row evidence array")
        .push(verified_evidence("RP-003"));
    write_json(&fixture.input, &input);

    let output = run_evaluate(temp.path(), &fixture, false);
    assert!(
        !output.status.success(),
        "manual-conflict row unexpectedly passed parity"
    );
    let report = read_json(&fixture.json_output);
    let conflict = report["capability"]["rows"]
        .as_array()
        .expect("capability rows")
        .iter()
        .find(|row| row["test_id"] == "RP-003")
        .expect("RP-003 audit row");
    assert_eq!(conflict["audit_status"], "conflict");
    assert_eq!(report["decision"]["parity_claim"], "blocked");
}

#[test]
fn evaluate_end_to_end_distinguishes_version_constraints_within_one_locale_architecture_variant() {
    let temp = tempfile::tempdir().expect("tempdir");
    let fixture = write_fixture(temp.path(), true, true);
    let mut input = complete_input();
    let coverage = input["catalog"]["coverage"]
        .as_array_mut()
        .expect("coverage array");
    coverage.retain(|entry| {
        !(entry["target_id"] == "target-00" && entry["version_constraint"] == "2.0")
    });
    write_json(&fixture.input, &input);

    let output = run_evaluate(temp.path(), &fixture, false);
    assert!(
        !output.status.success(),
        "missing same-locale/architecture 2.0 coverage unexpectedly passed"
    );
    let report = read_json(&fixture.json_output);
    assert_eq!(report["catalog"]["covered_variant_count"], 50);
    assert!(
        report["catalog"]["missing_or_incomplete_variants"]
            .as_array()
            .expect("variant gaps")
            .iter()
            .any(|gap| { gap["target_id"] == "target-00" && gap["version_constraint"] == "2.0" }),
        "missing target-00 2.0 variant gap in report"
    );
}

#[test]
fn evaluate_end_to_end_rejects_unknown_matrix_evidence_state_before_writing_reports() {
    let temp = tempfile::tempdir().expect("tempdir");
    let fixture = write_fixture(temp.path(), true, true);
    let matrix = std::fs::read_to_string(&fixture.matrix).expect("read matrix fixture");
    let mutated = matrix.replacen("manual-derived-unverified", "manual-state-typo", 1);
    std::fs::write(&fixture.matrix, mutated).expect("write mutated matrix fixture");

    let output = run_evaluate(temp.path(), &fixture, true);
    assert!(!output.status.success());
    assert!(
        utf8(&output.stderr).contains("unknown evidence state"),
        "unexpected stderr: {}",
        utf8(&output.stderr)
    );
    assert!(!fixture.json_output.exists());
}

#[test]
fn evaluate_end_to_end_rejects_inconsistent_input_before_writing_reports() {
    let cases: Vec<ValidationCase> = vec![
        (
            "unknown row evidence",
            |input| {
                input["row_evidence"]
                    .as_array_mut()
                    .expect("row evidence array")
                    .push(json!({"test_id": "RP-999", "status": "unverified"}));
            },
            "unknown parity row RP-999",
        ),
        (
            "verified evidence missing evidence reference",
            |input| {
                object_mut(&mut input["row_evidence"][0]).remove("evidence_ref");
            },
            "requires evidence_ref",
        ),
        (
            "duplicate readiness area",
            |input| {
                let duplicate = input["readiness"][0].clone();
                input["readiness"]
                    .as_array_mut()
                    .expect("readiness array")
                    .push(duplicate);
            },
            "duplicate readiness area",
        ),
        (
            "omitted critical defect disposition",
            |input| {
                object_mut(input).remove("critical_defects");
            },
            "missing field `critical_defects`",
        ),
        (
            "omitted known-difference publication",
            |input| {
                object_mut(input).remove("known_differences");
            },
            "missing field `known_differences`",
        ),
        (
            "catalog path traversal",
            |input| {
                input["catalog"]["corpus_path"] = json!("../outside-corpus.json");
            },
            "controlled repository-relative path",
        ),
        (
            "catalog Windows UNC path",
            |input| {
                input["catalog"]["corpus_path"] = json!(r"\\server\share\corpus.json");
            },
            "controlled repository-relative path",
        ),
    ];

    for (name, mutate, expected_error) in cases {
        let temp = tempfile::tempdir().expect("tempdir");
        let fixture = write_fixture(temp.path(), true, true);
        let mut input = complete_input();
        mutate(&mut input);
        write_json(&fixture.input, &input);

        let output = run_evaluate(temp.path(), &fixture, true);
        assert!(
            !output.status.success(),
            "{name} unexpectedly evaluated successfully"
        );
        assert!(
            utf8(&output.stderr).contains(expected_error),
            "{name} did not report {expected_error:?}: {}",
            utf8(&output.stderr)
        );
        assert!(
            !fixture.json_output.exists(),
            "{name} must not write a JSON report after input rejection"
        );
    }
}

#[test]
fn evaluate_end_to_end_rejects_catalog_coverage_for_unknown_targets() {
    let temp = tempfile::tempdir().expect("tempdir");
    let fixture = write_fixture(temp.path(), true, true);
    let mut input = complete_input();
    input["catalog"]["coverage"] = json!([{
        "target_id": "unknown-target",
        "version_constraint": "1.0",
        "version": "1.0",
        "locale": "en-US",
        "architecture": "X64",
        "match_status": "correct-exact",
        "cleanup_status": "passed",
        "evidence_refs": ["synthetic://unknown-target"],
    }]);
    write_json(&fixture.input, &input);

    let output = run_evaluate(temp.path(), &fixture, true);
    assert!(!output.status.success());
    assert!(
        utf8(&output.stderr).contains("unknown corpus target"),
        "unexpected stderr: {}",
        utf8(&output.stderr)
    );
    assert!(!fixture.json_output.exists());
}

#[test]
fn evaluate_end_to_end_rejects_catalog_coverage_for_unknown_variants() {
    let temp = tempfile::tempdir().expect("tempdir");
    let fixture = write_fixture(temp.path(), true, true);
    let mut input = complete_input();
    input["catalog"]["coverage"] = json!([{
        "target_id": "target-00",
        "version_constraint": "9.0",
        "version": "9.0",
        "locale": "en-US",
        "architecture": "X64",
        "match_status": "correct-exact",
        "cleanup_status": "passed",
        "evidence_refs": ["synthetic://unknown-variant"],
    }]);
    write_json(&fixture.input, &input);

    let output = run_evaluate(temp.path(), &fixture, true);
    assert!(!output.status.success());
    assert!(
        utf8(&output.stderr).contains("does not match a corpus reference variant"),
        "unexpected stderr: {}",
        utf8(&output.stderr)
    );
    assert!(!fixture.json_output.exists());
}
