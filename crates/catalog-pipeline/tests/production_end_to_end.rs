use std::path::{Path, PathBuf};
use std::process::{Command, Output};

use serde_json::{Value, json};
use wcleaner_catalog::{
    CatalogBundle, CatalogCache, CatalogFreshness, SignedCatalogIndex, StalePolicy, TrustedKeys,
    generate_signing_seed, signing_key_from_seed_hex, trusted_key_from_hex, validate_bundle,
    validate_index,
};
use wcleaner_catalog_pipeline::{
    CatalogProductionManifest, ProductionRunFailurePhase, ProductionRunOutcome,
    ProductionRunReport, ProductionStage,
};

const PRODUCTION_BIN: &str = env!("CARGO_BIN_EXE_wcleaner-catalog-production");
const PRODUCTION_FIXTURE_BIN: &str = env!("CARGO_BIN_EXE_wcleaner-catalog-production-fixture");
const PUBLISHER_BIN: &str = env!("CARGO_BIN_EXE_wcleaner-catalog-publisher");
#[derive(Clone, Copy, Default)]
struct PlanOptions {
    fail_review: bool,
    shared_vm: bool,
    undeclared_variant: bool,
    inconsistent_review: bool,
    inconsistent_replay: bool,
    inconsistent_cleanup: bool,
    invalid_normalized: bool,
}

#[test]
fn production_run_publishes_signed_provenance_without_private_payloads() {
    let temp = tempfile::tempdir().unwrap();
    let matrix = write_target_matrix(temp.path());
    let plan = write_plan(temp.path(), PlanOptions::default());
    let workspace = temp.path().join("workspace");
    let manifest_path = temp.path().join("production-manifest.json");
    let report_path = temp.path().join("production-report.json");

    let run = run_production(&plan, &matrix, &workspace, &manifest_path, &report_path);
    assert_success(&run);

    let report_bytes = std::fs::read(&report_path).unwrap();
    let report_text = String::from_utf8_lossy(&report_bytes);
    let temp_root_text = temp.path().to_string_lossy().into_owned();
    assert!(!report_text.contains(&temp_root_text));
    assert!(!report_text.contains("wcleaner-catalog-production-fixture"));
    let report: ProductionRunReport = serde_json::from_slice(&report_bytes).unwrap();
    assert_eq!(report.outcome, ProductionRunOutcome::Completed);
    assert_eq!(report.stages.len(), 5);
    assert_ne!(report.capture_vm_instance_id, report.replay_vm_instance_id);
    for artifact in [
        "installer-input.bin",
        "raw-trace.json",
        "normalized-trace.json",
        "redaction-review.json",
        "replay-log.json",
        "cleanup-report.json",
    ] {
        assert!(workspace.join("evidence").join(artifact).is_file());
    }

    let (seed_path, seed_hex) = write_signing_seed(temp.path());
    let static_root = temp.path().join("static-catalog");
    let publish = Command::new(PUBLISHER_BIN)
        .arg("--manifest")
        .arg(&manifest_path)
        .arg("--output")
        .arg(&static_root)
        .arg("--signing-key-file")
        .arg(&seed_path)
        .arg("--key-id")
        .arg("catalog-2026")
        .output()
        .unwrap();
    assert_success(&publish);

    let index: SignedCatalogIndex =
        serde_json::from_slice(&std::fs::read(static_root.join("index.json")).unwrap()).unwrap();
    let signing_key = signing_key_from_seed_hex(&seed_hex).unwrap();
    let verifying_key_hex = hex_encode(&signing_key.verifying_key_bytes());
    let keys = TrustedKeys::try_new(vec![
        trusted_key_from_hex("catalog-2026", &verifying_key_hex, 0, None).unwrap(),
    ])
    .unwrap();
    validate_index(&index, &keys, 250, StalePolicy::Reject).unwrap();

    let bundle_path = static_root
        .join("bundles")
        .join(index.payload.bundles[0].object_file_name());
    let bundle_bytes = std::fs::read(&bundle_path).unwrap();
    let bundle: CatalogBundle = serde_json::from_slice(&bundle_bytes).unwrap();
    validate_bundle(&bundle).unwrap();
    let provenance = bundle.records[0]
        .provenance
        .as_ref()
        .expect("signed catalog record must carry provenance");
    assert_eq!(provenance.review.reviewer_id, "catalog-reviewer-01");
    assert!(provenance.review.approved);
    assert!(provenance.replay.independent_clean_room_vm);
    assert_eq!(provenance.evidence.len(), 6);

    let cache = CatalogCache::new(temp.path().join("cache"));
    cache
        .install_bundle_download(&index.payload.bundles[0], &bundle_bytes)
        .unwrap();
    cache.install_signed_index(&index, &keys, 250).unwrap();
    let cached = cache.load_last_known_good(&keys, 250).unwrap();
    assert_eq!(cached.freshness, CatalogFreshness::Fresh);
    assert!(cached.issues.is_empty());
    assert_eq!(cached.records.len(), 1);
    assert_eq!(
        cached.records[0]
            .provenance
            .as_ref()
            .map(|provenance| provenance.review.reviewer_id.as_str()),
        Some("catalog-reviewer-01")
    );

    let manifest: CatalogProductionManifest =
        serde_json::from_slice(&std::fs::read(&manifest_path).unwrap()).unwrap();
    assert_eq!(manifest.records[0].provenance.evidence, provenance.evidence);
    let bundle_text = String::from_utf8(bundle_bytes).unwrap();
    assert!(!bundle_text.contains("SYNTHETIC-RAW-TRACE-NOT-FOR-PUBLICATION"));
    assert!(!bundle_text.contains("SYNTHETIC-INSTALLER-PAYLOAD-NOT-EXECUTABLE"));
}

#[test]
fn failed_redaction_review_stops_before_replay_and_writes_no_manifest() {
    let temp = tempfile::tempdir().unwrap();
    let matrix = write_target_matrix(temp.path());
    let plan = write_plan(
        temp.path(),
        PlanOptions {
            fail_review: true,
            ..PlanOptions::default()
        },
    );
    let workspace = temp.path().join("workspace");
    let manifest_path = temp.path().join("production-manifest.json");
    let report_path = temp.path().join("production-report.json");

    let run = run_production(&plan, &matrix, &workspace, &manifest_path, &report_path);
    assert!(!run.status.success());

    let report: ProductionRunReport =
        serde_json::from_slice(&std::fs::read(&report_path).unwrap()).unwrap();
    assert_eq!(report.outcome, ProductionRunOutcome::Failed);
    assert_eq!(
        report.failure_phase,
        Some(ProductionRunFailurePhase::StageExecution)
    );
    assert_eq!(report.failure_stage, Some(ProductionStage::RedactionReview));
    assert_eq!(report.stages.len(), 3);
    assert!(!manifest_path.exists());
    assert!(!workspace.join("evidence").join("replay-log.json").exists());
    assert!(
        !workspace
            .join("evidence")
            .join("cleanup-report.json")
            .exists()
    );
}

#[test]
fn mismatched_redaction_attestation_stops_before_replay_and_writes_no_manifest() {
    let temp = tempfile::tempdir().unwrap();
    let matrix = write_target_matrix(temp.path());
    let plan = write_plan(
        temp.path(),
        PlanOptions {
            inconsistent_review: true,
            ..PlanOptions::default()
        },
    );
    let workspace = temp.path().join("workspace");
    let manifest_path = temp.path().join("production-manifest.json");
    let report_path = temp.path().join("production-report.json");

    let run = run_production(&plan, &matrix, &workspace, &manifest_path, &report_path);
    assert!(!run.status.success());

    let report: ProductionRunReport =
        serde_json::from_slice(&std::fs::read(&report_path).unwrap()).unwrap();
    assert_eq!(report.outcome, ProductionRunOutcome::Failed);
    assert_eq!(
        report.failure_phase,
        Some(ProductionRunFailurePhase::EvidenceValidation)
    );
    assert_eq!(report.failure_stage, Some(ProductionStage::RedactionReview));
    assert_eq!(report.stages.len(), 3);
    assert!(!manifest_path.exists());
    assert!(!workspace.join("evidence").join("replay-log.json").exists());
}

#[test]
fn mismatched_replay_attestation_stops_before_cleanup_and_writes_no_manifest() {
    let temp = tempfile::tempdir().unwrap();
    let matrix = write_target_matrix(temp.path());
    let plan = write_plan(
        temp.path(),
        PlanOptions {
            inconsistent_replay: true,
            ..PlanOptions::default()
        },
    );
    let workspace = temp.path().join("workspace");
    let manifest_path = temp.path().join("production-manifest.json");
    let report_path = temp.path().join("production-report.json");

    let run = run_production(&plan, &matrix, &workspace, &manifest_path, &report_path);
    assert!(!run.status.success());

    let report: ProductionRunReport =
        serde_json::from_slice(&std::fs::read(&report_path).unwrap()).unwrap();
    assert_eq!(report.outcome, ProductionRunOutcome::Failed);
    assert_eq!(
        report.failure_phase,
        Some(ProductionRunFailurePhase::EvidenceValidation)
    );
    assert_eq!(
        report.failure_stage,
        Some(ProductionStage::IndependentReplay)
    );
    assert_eq!(report.stages.len(), 4);
    assert!(!manifest_path.exists());
    assert!(workspace.join("evidence").join("replay-log.json").exists());
    assert!(
        !workspace
            .join("evidence")
            .join("cleanup-report.json")
            .exists()
    );
}

#[test]
fn residual_cleanup_attestation_writes_no_manifest() {
    let temp = tempfile::tempdir().unwrap();
    let matrix = write_target_matrix(temp.path());
    let plan = write_plan(
        temp.path(),
        PlanOptions {
            inconsistent_cleanup: true,
            ..PlanOptions::default()
        },
    );
    let workspace = temp.path().join("workspace");
    let manifest_path = temp.path().join("production-manifest.json");
    let report_path = temp.path().join("production-report.json");

    let run = run_production(&plan, &matrix, &workspace, &manifest_path, &report_path);
    assert!(!run.status.success());

    let report: ProductionRunReport =
        serde_json::from_slice(&std::fs::read(&report_path).unwrap()).unwrap();
    assert_eq!(report.outcome, ProductionRunOutcome::Failed);
    assert_eq!(
        report.failure_phase,
        Some(ProductionRunFailurePhase::EvidenceValidation)
    );
    assert_eq!(
        report.failure_stage,
        Some(ProductionStage::CleanupVerification)
    );
    assert_eq!(report.stages.len(), 5);
    assert!(!manifest_path.exists());
    assert!(
        workspace
            .join("evidence")
            .join("cleanup-report.json")
            .exists()
    );
}

#[test]
fn invalid_normalized_trace_stops_before_redaction_review_and_writes_no_manifest() {
    let temp = tempfile::tempdir().unwrap();
    let matrix = write_target_matrix(temp.path());
    let plan = write_plan(
        temp.path(),
        PlanOptions {
            invalid_normalized: true,
            ..PlanOptions::default()
        },
    );
    let workspace = temp.path().join("workspace");
    let manifest_path = temp.path().join("production-manifest.json");
    let report_path = temp.path().join("production-report.json");

    let run = run_production(&plan, &matrix, &workspace, &manifest_path, &report_path);
    assert!(!run.status.success());

    let report: ProductionRunReport =
        serde_json::from_slice(&std::fs::read(&report_path).unwrap()).unwrap();
    assert_eq!(report.outcome, ProductionRunOutcome::Failed);
    assert_eq!(
        report.failure_phase,
        Some(ProductionRunFailurePhase::EvidenceValidation)
    );
    assert_eq!(
        report.failure_stage,
        Some(ProductionStage::CaptureInstallation)
    );
    assert_eq!(report.stages.len(), 2);
    assert!(!manifest_path.exists());
    assert!(
        !workspace
            .join("evidence")
            .join("redaction-review.json")
            .exists()
    );
}

#[test]
fn shared_vm_identity_is_rejected_before_any_hook_executes() {
    let temp = tempfile::tempdir().unwrap();
    let matrix = write_target_matrix(temp.path());
    let plan = write_plan(
        temp.path(),
        PlanOptions {
            shared_vm: true,
            ..PlanOptions::default()
        },
    );
    let workspace = temp.path().join("workspace");
    let manifest_path = temp.path().join("production-manifest.json");
    let report_path = temp.path().join("production-report.json");

    let run = run_production(&plan, &matrix, &workspace, &manifest_path, &report_path);
    assert!(!run.status.success());
    assert!(!report_path.exists());
    assert!(!manifest_path.exists());
    assert!(
        !workspace
            .join("evidence")
            .join("installer-input.bin")
            .exists()
    );
}

#[test]
fn undeclared_target_variant_is_rejected_before_any_hook_executes() {
    let temp = tempfile::tempdir().unwrap();
    let matrix = write_target_matrix(temp.path());
    let plan = write_plan(
        temp.path(),
        PlanOptions {
            undeclared_variant: true,
            ..PlanOptions::default()
        },
    );
    let workspace = temp.path().join("workspace");
    let manifest_path = temp.path().join("production-manifest.json");
    let report_path = temp.path().join("production-report.json");

    let run = run_production(&plan, &matrix, &workspace, &manifest_path, &report_path);
    assert!(!run.status.success());
    assert!(!report_path.exists());
    assert!(!manifest_path.exists());
    assert!(
        !workspace
            .join("evidence")
            .join("installer-input.bin")
            .exists()
    );
}

#[test]
fn publisher_rejects_personal_identifiers_end_to_end() {
    let temp = tempfile::tempdir().unwrap();
    let matrix = write_target_matrix(temp.path());
    let plan = write_plan(temp.path(), PlanOptions::default());
    let workspace = temp.path().join("workspace");
    let manifest_path = temp.path().join("production-manifest.json");
    let report_path = temp.path().join("production-report.json");
    assert_success(&run_production(
        &plan,
        &matrix,
        &workspace,
        &manifest_path,
        &report_path,
    ));

    let mut manifest: Value =
        serde_json::from_slice(&std::fs::read(&manifest_path).unwrap()).unwrap();
    manifest["records"][0]["display_name"] = json!("Fixture App ada@example.com");
    std::fs::write(
        &manifest_path,
        serde_json::to_vec_pretty(&manifest).unwrap(),
    )
    .unwrap();
    let (seed_path, _) = write_signing_seed(temp.path());
    let static_root = temp.path().join("static-catalog");
    let publish = Command::new(PUBLISHER_BIN)
        .arg("--manifest")
        .arg(&manifest_path)
        .arg("--output")
        .arg(&static_root)
        .arg("--signing-key-file")
        .arg(&seed_path)
        .arg("--key-id")
        .arg("catalog-2026")
        .output()
        .unwrap();
    assert!(!publish.status.success());
    assert!(!static_root.join("index.json").exists());
}

fn run_production(
    plan: &Path,
    matrix: &Path,
    workspace: &Path,
    manifest_path: &Path,
    report_path: &Path,
) -> Output {
    production_command()
        .arg("run")
        .arg("--plan")
        .arg(plan)
        .arg("--matrix")
        .arg(matrix)
        .arg("--workspace")
        .arg(workspace)
        .arg("--manifest-out")
        .arg(manifest_path)
        .arg("--report-out")
        .arg(report_path)
        .arg("--now-epoch-seconds")
        .arg("200")
        .output()
        .unwrap()
}

fn production_command() -> Command {
    let mut command = Command::new(PRODUCTION_BIN);
    let fixture_dir = Path::new(PRODUCTION_FIXTURE_BIN)
        .parent()
        .expect("fixture binary must have a parent directory");
    let mut paths = vec![fixture_dir.to_path_buf()];
    if let Some(existing) = std::env::var_os("PATH") {
        paths.extend(std::env::split_paths(&existing));
    }
    command.env("PATH", std::env::join_paths(paths).unwrap());
    command
}

fn write_plan(root: &Path, options: PlanOptions) -> PathBuf {
    let fixture_program = Path::new(PRODUCTION_FIXTURE_BIN)
        .file_name()
        .unwrap()
        .to_string_lossy()
        .into_owned();
    let vm_build = json!({
        "name": "wc-catalog-win2022-x64-base",
        "os_product": "Windows Server 2022",
        "os_version": "10.0",
        "os_build": 20348,
        "architecture": "X64",
        "image_sha256": "b".repeat(64),
    });
    let locale = if options.undeclared_variant {
        "fr-FR"
    } else {
        "en-US"
    };
    let replay_instance = if options.shared_vm {
        "capture-vm-001"
    } else {
        "replay-vm-001"
    };
    let mut review_arguments = vec![
        json!("redaction-review"),
        json!("--normalized-trace"),
        json!("{normalized-trace}"),
        json!("--output"),
        json!("{redaction-review}"),
        json!("--reviewer-id"),
        json!("{reviewer-id}"),
    ];
    if options.inconsistent_review {
        review_arguments.push(json!("--inconsistent"));
    }
    if options.fail_review {
        review_arguments.push(json!("--fail"));
    }
    let mut replay_arguments = vec![
        json!("independent-replay"),
        json!("--normalized-trace"),
        json!("{normalized-trace}"),
        json!("--output"),
        json!("{replay-log}"),
        json!("--vm-instance"),
        json!("{replay-vm-instance}"),
        json!("--vm-image-sha256"),
        json!("{vm-image-sha256}"),
    ];
    if options.inconsistent_replay {
        replay_arguments.push(json!("--inconsistent"));
    }
    let mut capture_arguments = vec![
        json!("capture-installation"),
        json!("--installer-input"),
        json!("{installer-input}"),
        json!("--raw-output"),
        json!("{raw-trace}"),
        json!("--normalized-output"),
        json!("{normalized-trace}"),
        json!("--vm-instance"),
        json!("{capture-vm-instance}"),
        json!("--vm-image-sha256"),
        json!("{vm-image-sha256}"),
    ];
    if options.invalid_normalized {
        capture_arguments.push(json!("--invalid-normalized"));
    }
    let mut cleanup_arguments = vec![
        json!("cleanup-verification"),
        json!("--replay-log"),
        json!("{replay-log}"),
        json!("--output"),
        json!("{cleanup-report}"),
        json!("--vm-instance"),
        json!("{replay-vm-instance}"),
    ];
    if options.inconsistent_cleanup {
        cleanup_arguments.push(json!("--inconsistent"));
    }
    let plan = json!({
        "schema_version": 1,
        "run_id": "fixture-run",
        "corpus_id": "catalog-fixture",
        "index_version": 1,
        "expires_after_seconds": 200,
        "target_id": "fixture-app",
        "record_id": "fixture-1-0-0-en-us-x64",
        "product_id": "{FIXTURE}",
        "display_name": "Fixture App",
        "reviewer_id": "catalog-reviewer-01",
        "capture_variant": {
            "version": "1.0.0",
            "locale": locale,
            "architecture": "X64",
        },
        "capture_vm": {
            "instance_id": "capture-vm-001",
            "build": vm_build,
        },
        "replay_vm": {
            "instance_id": replay_instance,
            "build": vm_build,
        },
        "stages": {
            "acquire_installer": {
                "program": fixture_program,
                "arguments": ["acquire-installer", "--output", "{installer-input}"],
            },
            "capture_installation": {
                "program": fixture_program,
                "arguments": capture_arguments,
            },
            "redaction_review": {
                "program": fixture_program,
                "arguments": review_arguments,
            },
            "independent_replay": {
                "program": fixture_program,
                "arguments": replay_arguments,
            },
            "cleanup_verification": {
                "program": fixture_program,
                "arguments": cleanup_arguments,
            },
        },
        "command_timeout_seconds": 30,
    });
    let path = root.join("production-plan.json");
    std::fs::write(&path, serde_json::to_vec_pretty(&plan).unwrap()).unwrap();
    path
}

fn write_target_matrix(root: &Path) -> PathBuf {
    let targets = (0..25)
        .map(|index| {
            json!({
                "target_id": if index == 0 { "fixture-app".to_string() } else { format!("other-{index}") },
                "product_name": if index == 0 { "Fixture App".to_string() } else { format!("Other {index}") },
                "publisher": "Fixture Publisher",
                "category": format!("category-{}", index % 5),
                "license_model": if index % 2 == 0 { "open-source" } else { "commercial" },
                "capture_variants": [{
                    "version": "pinned-at-capture",
                    "locale": "en-US",
                    "architecture": "X64",
                }],
                "rationale": "synthetic end-to-end target coverage",
            })
        })
        .collect::<Vec<_>>();
    let matrix = json!({
        "schema_version": 1,
        "targets": targets,
    });
    let path = root.join("target-matrix.json");
    std::fs::write(&path, serde_json::to_vec_pretty(&matrix).unwrap()).unwrap();
    path
}

fn assert_success(output: &Output) {
    assert!(
        output.status.success(),
        "command failed\nstdout:\n{}\nstderr:\n{}",
        String::from_utf8_lossy(&output.stdout),
        String::from_utf8_lossy(&output.stderr)
    );
}

fn write_signing_seed(root: &Path) -> (PathBuf, String) {
    let seed = generate_signing_seed().unwrap();
    let seed_hex = hex_encode(&seed);
    let seed_path = root.join("offline-seed.hex");
    std::fs::write(&seed_path, format!("{seed_hex}\n")).unwrap();
    (seed_path, seed_hex)
}

fn hex_encode(bytes: &[u8]) -> String {
    bytes.iter().map(|byte| format!("{byte:02x}")).collect()
}
