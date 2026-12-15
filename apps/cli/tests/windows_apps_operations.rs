#![cfg(windows)]

use serde_json::json;
use std::path::Path;
use std::process::Command;

const LEFT_SID: &str = "S-1-5-21-1000000001-1000000002-1000000003-1001";
const RIGHT_SID: &str = "S-1-5-21-1000000001-1000000002-1000000003-1002";
const SHARED_APP: &str = "SharedApp_1.0.0.0_x64__fixturepub";
const UNRELATED_APP: &str = "UnrelatedApp_1.0.0.0_x64__fixturepub";
const DEPENDENT_APP: &str = "DependentApp_1.0.0.0_x64__fixturepub";
const DEPENDENCY_APP: &str = "DependencyApp_1.0.0.0_x64__fixturepub";
const SYSTEM_APP: &str = "ProtectedSystem_1.0.0.0_x64__fixturepub";

fn cli_output(args: &[String]) -> std::process::Output {
    Command::new(env!("CARGO_BIN_EXE_wcleaner-cli"))
        .args(args)
        .output()
        .unwrap()
}

fn cli_json(args: &[String]) -> serde_json::Value {
    let output = cli_output(args);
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

fn cli_error(args: &[String]) -> (i32, serde_json::Value, String) {
    let output = cli_output(args);
    assert!(
        !output.status.success(),
        "CLI unexpectedly succeeded: stdout={}",
        String::from_utf8_lossy(&output.stdout)
    );
    (
        output.status.code().unwrap_or(-1),
        serde_json::from_slice(&output.stderr).unwrap_or_else(|error| {
            panic!(
                "CLI stderr was not JSON: {error}; stderr={}",
                String::from_utf8_lossy(&output.stderr)
            )
        }),
        String::from_utf8_lossy(&output.stdout).into_owned(),
    )
}

fn write_fixture(temp: &tempfile::TempDir, name: &str, document: &serde_json::Value) -> String {
    let path = temp.path().join(name);
    std::fs::write(&path, serde_json::to_vec_pretty(document).unwrap()).unwrap();
    path.display().to_string()
}

fn package(full_name: &str, family_name: &str) -> serde_json::Value {
    let mut parts = full_name.split('_');
    let name = parts.next().unwrap();
    let version = parts.next().unwrap_or("1.0.0.0");
    json!({
        "name": name,
        "package_full_name": full_name,
        "version": version,
        "publisher": "CN=WCleanerFixture",
        "install_location": null,
        "framework": false,
        "resource_package": false,
        "non_removable": false,
        "system_app": false,
        "signature_kind": 3,
        "dependencies": [],
        "package_family_name": family_name,
        "architecture": "x64",
        "publisher_id": family_name.rsplit('_').next().unwrap_or("fixturepub"),
        "resource_id": "",
        "bundle": false,
        "optional": false,
        "development_mode": false,
        "status_ok": true,
        "status_details": [],
        "non_removable_known": true
    })
}

fn query_ok() -> serde_json::Value {
    json!({"state": "ok", "detail": null})
}

fn supported_platform() -> serde_json::Value {
    json!({
        "windows_major": 10,
        "windows_minor": 0,
        "windows_build": 19045,
        "product_name": "Windows 10 Pro fixture",
        "edition_id": "Professional",
        "installation_type": "Client",
        "package_manager_supported": true,
        "provisioned_packages_supported": true,
        "detail": "fixture supported platform"
    })
}

fn account(
    sid: &str,
    current_user: bool,
    registrations: Vec<serde_json::Value>,
) -> serde_json::Value {
    json!({
        "user_security_id": sid,
        "current_user": current_user,
        "query": query_ok(),
        "registrations": registrations,
    })
}

fn progress_events() -> serde_json::Value {
    json!([
        {"state": "queued", "state_value": 0, "percentage": 0},
        {"state": "processing", "state_value": 1, "percentage": 35},
        {"state": "processing", "state_value": 1, "percentage": 100},
    ])
}

fn operation_behavior(outcome: &str) -> serde_json::Value {
    match outcome {
        "success" => json!({
            "outcome": "success",
            "progress": progress_events(),
            "async_operation_id": 42,
            "extended_error_code": 0,
            "activity_id": "00000000-0000-0000-0000-000000000042",
        }),
        "deployment_failure" => json!({
            "outcome": "deployment_failure",
            "progress": progress_events(),
            "async_operation_id": 42,
            "final_async_status": "error",
            "async_error_code": -2147009286,
            "extended_error_code": -2147009286,
            "error_text": "fixture deployment failure 0x80073CFA",
            "activity_id": "00000000-0000-0000-0000-000000000042",
        }),
        "reset_removed_package" | "provisioning_changed" | "post_operation_regression" => json!({
            "outcome": outcome,
            "progress": progress_events(),
            "async_operation_id": 42,
            "extended_error_code": 0,
            "activity_id": "00000000-0000-0000-0000-000000000042",
        }),
        other => panic!("unsupported fixture outcome {other}"),
    }
}

fn insert_behavior(
    document: &mut serde_json::Value,
    operation: &str,
    package_full_name: &str,
    behavior: serde_json::Value,
) {
    document["operation_simulation"][operation]
        .as_object_mut()
        .unwrap()
        .insert(package_full_name.to_string(), behavior);
}

fn operation_fixture(
    install_location: &Path,
    remove_outcome: &str,
    reset_outcome: &str,
) -> serde_json::Value {
    let mut shared = package(SHARED_APP, "SharedApp_fixturepub");
    shared["install_location"] = json!(install_location.display().to_string());
    let unrelated = package(UNRELATED_APP, "UnrelatedApp_fixturepub");
    let mut remove = serde_json::Map::new();
    remove.insert(SHARED_APP.to_string(), operation_behavior(remove_outcome));
    let mut reset = serde_json::Map::new();
    reset.insert(SHARED_APP.to_string(), operation_behavior(reset_outcome));

    json!({
        "schema_version": 1,
        "support": supported_platform(),
        "current_user_security_id": LEFT_SID,
        "accounts": [
            account(LEFT_SID, true, vec![shared.clone(), unrelated.clone()]),
            account(RIGHT_SID, false, vec![shared.clone(), unrelated]),
        ],
        "provisioned": {
            "query": query_ok(),
            "packages": [shared],
        },
        "operation_simulation": {
            "schema_version": 1,
            "reset_available": true,
            "remove": remove,
            "reset": reset,
        }
    })
}

fn mutation_args(verb: &str, fixture: &str, database: &Path, packages: &[&str]) -> Vec<String> {
    let mut args = vec!["windows-apps".into(), verb.into()];
    for package in packages {
        args.push("--package-full-name".into());
        args.push((*package).into());
    }
    args.extend([
        "--approve".into(),
        "--inventory-fixture".into(),
        fixture.into(),
        "--database".into(),
        database.display().to_string(),
    ]);
    args
}

fn history_details(database: &Path, operation_id: &str) -> serde_json::Value {
    cli_json(&[
        "history".into(),
        "details".into(),
        "--vault".into(),
        database
            .with_file_name("fixture-vault")
            .display()
            .to_string(),
        "--database".into(),
        database.display().to_string(),
        "--operation-id".into(),
        operation_id.into(),
        "--include-targets".into(),
    ])
}

#[test]
fn revo_windows_app_alias_plans_by_exact_names_and_executes_only_with_consent() {
    let temp = tempfile::tempdir().unwrap();
    let install = temp.path().join("shared-install");
    std::fs::create_dir_all(&install).unwrap();
    let fixture_document = operation_fixture(&install, "success", "success");
    let fixture = write_fixture(&temp, "operations.json", &fixture_document);
    let database = temp.path().join("history.db");

    let plan = cli_json(&[
        "/wa".into(),
        "SharedApp;UnrelatedApp".into(),
        "--inventory-fixture".into(),
        fixture.clone(),
    ]);
    assert_eq!(plan["scan_only"].as_bool(), Some(true));
    assert_eq!(plan["mutation_enabled"].as_bool(), Some(false));
    assert_eq!(plan["batch_size"].as_u64(), Some(2));
    let full_names = plan["packages"]
        .as_array()
        .unwrap()
        .iter()
        .filter_map(|package| package["package_full_name"].as_str())
        .collect::<Vec<_>>();
    assert!(full_names.contains(&SHARED_APP), "{plan}");
    assert!(full_names.contains(&UNRELATED_APP), "{plan}");
    assert!(
        !database.exists(),
        "read-only /wa planning created a database"
    );

    let missing_consent = cli_error(&[
        "/wa".into(),
        "SharedApp".into(),
        "--execute".into(),
        "--inventory-fixture".into(),
        fixture.clone(),
        "--database".into(),
        database.display().to_string(),
    ]);
    assert_eq!(missing_consent.0, 3, "{}", missing_consent.1);
    assert_eq!(
        missing_consent.1["error"]["class"].as_str(),
        Some("approval_required")
    );
    assert!(!database.exists(), "missing consent created a database");

    let output = cli_json(&[
        "/wa".into(),
        "SharedApp".into(),
        "--execute".into(),
        "--approve".into(),
        "--inventory-fixture".into(),
        fixture,
        "--database".into(),
        database.display().to_string(),
    ]);
    assert_eq!(output["removal"]["completed_items"].as_u64(), Some(1));
    assert_eq!(output["fixture_backed_simulation"].as_bool(), Some(true));

    let invalid = cli_error(&["/wa".into(), ";;".into()]);
    assert_eq!(invalid.0, 2, "{}", invalid.1);
    assert_eq!(invalid.1["error"]["class"].as_str(), Some("syntax_error"));
}

#[test]
fn windows_app_exact_package_name_resolution_rejects_ambiguity() {
    let temp = tempfile::tempdir().unwrap();
    let install = temp.path().join("shared-install");
    std::fs::create_dir_all(&install).unwrap();
    let mut document = operation_fixture(&install, "success", "success");
    let mut duplicate = package(
        "SharedAppCopy_1.0.0.0_x64__fixturepub",
        "SharedAppCopy_fixturepub",
    );
    duplicate["name"] = json!("SharedApp");
    document["accounts"][0]["registrations"]
        .as_array_mut()
        .unwrap()
        .push(duplicate);
    let fixture = write_fixture(&temp, "ambiguous.json", &document);
    let (code, error, stdout) = cli_error(&[
        "windows-apps".into(),
        "plan-remove".into(),
        "--package-name".into(),
        "SharedApp".into(),
        "--inventory-fixture".into(),
        fixture,
    ]);
    assert_eq!(code, 4, "{error}");
    assert_eq!(error["error"]["class"].as_str(), Some("target_invalid"));
    assert!(
        error["error"]["message"]
            .as_str()
            .unwrap()
            .contains("exactly one package"),
        "{error}"
    );
    assert!(stdout.is_empty(), "unexpected stdout: {stdout}");
}

#[test]
fn reset_requires_data_loss_confirmation_and_is_journaled_as_distinct_from_removal() {
    let temp = tempfile::tempdir().unwrap();
    let install = temp.path().join("shared-install");
    std::fs::create_dir_all(&install).unwrap();
    let fixture = write_fixture(
        &temp,
        "operations.json",
        &operation_fixture(&install, "success", "success"),
    );
    let database = temp.path().join("history.db");

    let mut missing_confirmation = mutation_args("reset", &fixture, &database, &[SHARED_APP]);
    let (code, error, stdout) = cli_error(&missing_confirmation);
    assert_eq!(code, 3, "{error}");
    assert_eq!(error["error"]["class"].as_str(), Some("approval_required"));
    assert!(
        error["error"]["message"]
            .as_str()
            .unwrap()
            .contains("--confirm-data-loss"),
        "{error}"
    );
    assert!(stdout.is_empty(), "unexpected stdout: {stdout}");
    assert!(
        !database.exists(),
        "missing reset confirmation created a history database"
    );

    missing_confirmation.push("--confirm-data-loss".into());
    let output = cli_json(&missing_confirmation);
    assert_eq!(output["reset"]["completed_items"].as_u64(), Some(1));
    assert_eq!(output["reset"]["failed_items"].as_u64(), Some(0));
    assert_eq!(output["account_scope"].as_str(), Some("current_user"));
    assert_eq!(output["fixture_backed_simulation"].as_bool(), Some(true));
    let item = &output["items"][0];
    assert_eq!(item["state"].as_str(), Some("completed"));
    assert!(
        item["target"].get("StoreAppPackageReset").is_some(),
        "reset must use the distinct reset target type: {item}"
    );
    assert!(
        item["target"].get("StoreAppPackage").is_none(),
        "reset must not be journaled as removal: {item}"
    );
    let result = &item["payload"]["result"];
    assert_eq!(result["operation_kind"].as_str(), Some("reset"));
    assert_eq!(result["status"].as_str(), Some("reset"));
    assert_eq!(result["simulated_fixture_execution"].as_bool(), Some(true));
    assert_eq!(result["package_remains_installed"].as_bool(), Some(true));
    assert!(
        result["deployment"]["method"]
            .as_str()
            .unwrap()
            .contains("Reset-AppxPackage"),
        "{result}"
    );
    assert_eq!(
        result["provisioning"]["verified_unchanged"].as_bool(),
        Some(true)
    );
    assert_eq!(
        result["provisioning"]["deprovision_requested"].as_bool(),
        Some(false)
    );

    let operation_id = output["reset"]["operation_id"].as_str().unwrap();
    let history = history_details(&database, operation_id);
    assert_eq!(history["state"].as_str(), Some("completed"));
    assert_eq!(history["account_scope"].as_str(), Some("CurrentUser"));
    assert_eq!(history["total_items"].as_u64(), Some(1));
    assert_eq!(history["failed_items"].as_u64(), Some(0));
    assert!(
        history["items"][0]["target"]
            .get("StoreAppPackageReset")
            .is_some(),
        "history must preserve the reset target type: {history}"
    );
}

#[test]
fn current_user_removal_journals_native_async_evidence_and_scans_leftovers_read_only() {
    let temp = tempfile::tempdir().unwrap();
    let install = temp.path().join("shared-install");
    let nested = install.join("nested");
    std::fs::create_dir_all(&nested).unwrap();
    let leftover = nested.join("leftover.bin");
    std::fs::write(&leftover, b"synthetic leftover").unwrap();
    let negative_control = temp.path().join("negative-control.txt");
    std::fs::write(&negative_control, b"must survive").unwrap();
    let fixture = write_fixture(
        &temp,
        "operations.json",
        &operation_fixture(&install, "success", "success"),
    );
    let database = temp.path().join("history.db");

    let mut args = mutation_args("remove", &fixture, &database, &[SHARED_APP]);
    args.push("--scan-leftovers".into());
    let output = cli_json(&args);

    assert_eq!(output["removal"]["completed_items"].as_u64(), Some(1));
    assert_eq!(output["removal"]["failed_items"].as_u64(), Some(0));
    assert_eq!(output["account_scope"].as_str(), Some("current_user"));
    let result = &output["items"][0]["payload"]["result"];
    assert_eq!(result["operation_kind"].as_str(), Some("remove"));
    assert_eq!(result["status"].as_str(), Some("removed"));
    assert_eq!(result["simulated_fixture_execution"].as_bool(), Some(true));
    assert_eq!(result["registered_accounts_before"].as_u64(), Some(1));
    assert_eq!(result["registered_accounts_after"].as_u64(), Some(0));
    assert_eq!(result["removal_options"]["value"].as_u64(), Some(0));
    assert!(
        result["deployment"]["asynchronous"].as_bool() == Some(true),
        "{result}"
    );
    assert!(
        result["deployment"]["method"]
            .as_str()
            .unwrap()
            .contains("RemovePackageAsync"),
        "{result}"
    );
    assert_eq!(
        result["deployment"]["extended_error_code"]["hex"].as_str(),
        Some("0x00000000")
    );
    assert_eq!(
        result["deployment"]["async_operation_id"].as_u64(),
        Some(42)
    );
    assert_eq!(
        result["deployment"]["activity_id"].as_str(),
        Some("00000000-0000-0000-0000-000000000042")
    );
    assert!(
        result["deployment"]["progress"]
            .as_array()
            .unwrap()
            .iter()
            .any(|event| event["state"].as_str() == Some("processing")
                && event["percentage"].as_u64() == Some(35)),
        "{result}"
    );
    assert_eq!(
        result["provisioning"]["verified_unchanged"].as_bool(),
        Some(true)
    );

    assert_eq!(output["leftover_scan"]["requested"].as_bool(), Some(true));
    assert_eq!(output["leftover_scan"]["read_only"].as_bool(), Some(true));
    assert_eq!(
        output["leftover_scan_journal"]["journaled"].as_bool(),
        Some(true)
    );
    let candidates = output["leftover_scan"]["candidates"].as_array().unwrap();
    assert!(
        candidates.iter().any(|candidate| candidate["path"]
            .as_str()
            .is_some_and(|path| path.ends_with("leftover.bin"))),
        "leftover scan did not report the synthetic file: {candidates:?}"
    );
    assert_eq!(std::fs::read(&leftover).unwrap(), b"synthetic leftover");
    assert_eq!(std::fs::read(&negative_control).unwrap(), b"must survive");

    let operation_id = output["removal"]["operation_id"].as_str().unwrap();
    let store = wcleaner_storage::ReadOnlyStore::open_existing(&database).unwrap();
    let journal = store.operation_journal_entries(operation_id).unwrap();
    let evidence = journal
        .iter()
        .find(|entry| entry.transition == "evidence:store_app_leftover_scan")
        .unwrap_or_else(|| panic!("leftover scan evidence missing from journal: {journal:?}"));
    let evidence_payload: serde_json::Value = serde_json::from_str(&evidence.payload_json).unwrap();
    assert!(
        evidence_payload["candidate_count"].as_u64().unwrap() > 0,
        "{evidence_payload}"
    );
    assert_eq!(evidence_payload["read_only"].as_bool(), Some(true));

    let history = history_details(&database, operation_id);
    assert_eq!(history["state"].as_str(), Some("completed"));
    assert_eq!(history["account_scope"].as_str(), Some("CurrentUser"));
    assert_eq!(history["total_items"].as_u64(), Some(1));
    assert!(
        history["items"][0]["target"]
            .get("StoreAppPackage")
            .is_some(),
        "history must preserve the removal target type: {history}"
    );
    let evidence = history["journal_evidence"]
        .as_array()
        .unwrap_or_else(|| panic!("journal evidence missing from history details: {history}"))
        .iter()
        .find(|entry| entry["transition"].as_str() == Some("evidence:store_app_leftover_scan"))
        .cloned()
        .unwrap_or_else(|| panic!("leftover evidence missing from history details: {history}"));
    assert_eq!(evidence["payload"]["read_only"].as_bool(), Some(true));
    assert!(
        evidence["payload"]["candidate_count"].as_u64().unwrap() > 0,
        "{evidence}"
    );
}

#[test]
fn all_user_removal_requires_explicit_scope_confirmation_and_preserves_provisioning() {
    let temp = tempfile::tempdir().unwrap();
    let install = temp.path().join("shared-install");
    std::fs::create_dir_all(&install).unwrap();
    let fixture_document = operation_fixture(&install, "success", "success");
    let fixture = write_fixture(&temp, "operations.json", &fixture_document);
    let database = temp.path().join("history.db");

    let plan = cli_json(&[
        "windows-apps".into(),
        "plan-remove".into(),
        "--package-full-name".into(),
        SHARED_APP.into(),
        "--all-users".into(),
        "--inventory-fixture".into(),
        fixture.clone(),
    ]);
    assert_eq!(plan["account_scope"].as_str(), Some("all_users"));
    assert_eq!(
        plan["confirmation"]["confirm_all_users_required"].as_bool(),
        Some(true)
    );
    assert_eq!(
        plan["confirmation"]["deprovision_confirmation_offered"].as_bool(),
        Some(false)
    );
    assert_eq!(
        plan["packages"][0]["registration"]["registered_account_count"].as_u64(),
        Some(2)
    );
    assert!(
        plan["packages"][0]["registration"]["registered_user_sids"]
            .as_array()
            .unwrap()
            .iter()
            .any(|sid| sid.as_str() == Some(RIGHT_SID)),
        "{plan}"
    );

    let mut args = mutation_args("remove", &fixture, &database, &[SHARED_APP]);
    args.push("--all-users".into());
    let (code, error, stdout) = cli_error(&args);
    assert_eq!(code, 3, "{error}");
    assert_eq!(error["error"]["class"].as_str(), Some("approval_required"));
    assert!(
        error["error"]["message"]
            .as_str()
            .unwrap()
            .contains("--confirm-all-users"),
        "{error}"
    );
    assert!(stdout.is_empty(), "unexpected stdout: {stdout}");
    assert!(
        !database.exists(),
        "missing all-user confirmation created a history database"
    );

    args.push("--confirm-all-users".into());
    let output = cli_json(&args);
    assert_eq!(output["removal"]["completed_items"].as_u64(), Some(1));
    assert_eq!(output["account_scope"].as_str(), Some("all_users"));
    let result = &output["items"][0]["payload"]["result"];
    assert_eq!(result["account_scope"].as_str(), Some("all_users"));
    assert_eq!(result["registered_accounts_before"].as_u64(), Some(2));
    assert_eq!(result["registered_accounts_after"].as_u64(), Some(0));
    assert_eq!(result["removal_options"]["value"].as_u64(), Some(524_288));
    assert_eq!(
        result["removal_options"]["remove_for_all_users"].as_bool(),
        Some(true)
    );
    assert!(
        result["deployment"]["method"]
            .as_str()
            .unwrap()
            .contains("RemoveForAllUsers"),
        "{result}"
    );
    assert_eq!(
        result["provisioning"]["exact_package_provisioned_before"].as_bool(),
        Some(true)
    );
    assert_eq!(
        result["provisioning"]["exact_package_provisioned_after"].as_bool(),
        Some(true)
    );
    assert_eq!(
        result["provisioning"]["verified_unchanged"].as_bool(),
        Some(true)
    );
    assert_eq!(
        result["provisioning"]["deprovision_requested"].as_bool(),
        Some(false)
    );

    let operation_id = output["removal"]["operation_id"].as_str().unwrap();
    let history = history_details(&database, operation_id);
    assert_eq!(history["state"].as_str(), Some("completed"));
    assert_eq!(history["account_scope"].as_str(), Some("AllUsers"));
    assert_eq!(history["total_items"].as_u64(), Some(1));
}

#[test]
fn deployment_failure_is_structured_in_item_output_and_history() {
    let temp = tempfile::tempdir().unwrap();
    let install = temp.path().join("shared-install");
    std::fs::create_dir_all(&install).unwrap();
    let fixture = write_fixture(
        &temp,
        "operations.json",
        &operation_fixture(&install, "deployment_failure", "success"),
    );
    let database = temp.path().join("history.db");
    let args = mutation_args("remove", &fixture, &database, &[SHARED_APP]);

    let (code, error, stdout) = cli_error(&args);
    assert_eq!(code, 1, "{error}");
    assert_eq!(
        error["error"]["class"].as_str(),
        Some("operational_failure")
    );
    assert!(
        !stdout.is_empty(),
        "failure output was not written to stdout"
    );
    let output: serde_json::Value = serde_json::from_str(&stdout).unwrap();
    assert_eq!(output["removal"]["completed_items"].as_u64(), Some(0));
    assert_eq!(output["removal"]["failed_items"].as_u64(), Some(1));
    let item = &output["items"][0];
    assert_eq!(item["state"].as_str(), Some("failed"));
    let worker_error = &item["payload"]["error"];
    assert_eq!(
        worker_error["kind"].as_str(),
        Some("store_app_worker_failure")
    );
    let store_error = &worker_error["store_app_error"];
    assert_eq!(
        store_error["kind"].as_str(),
        Some("store_app_deployment_failure")
    );
    assert_eq!(
        store_error["details"]["stage"].as_str(),
        Some("deployment_result")
    );
    let deployment = &store_error["deployment"];
    assert_eq!(deployment["final_async_status"].as_str(), Some("error"));
    assert_eq!(
        deployment["async_error_code"]["hex"].as_str(),
        Some("0x80073CFA")
    );
    assert_eq!(
        deployment["extended_error_code"]["hex"].as_str(),
        Some("0x80073CFA")
    );
    assert!(
        deployment["error_text"]
            .as_str()
            .unwrap()
            .contains("fixture deployment failure"),
        "{deployment}"
    );
    assert!(
        deployment["progress"]
            .as_array()
            .unwrap()
            .iter()
            .any(|event| event["state"].as_str() == Some("processing")),
        "{deployment}"
    );

    let operation_id = output["removal"]["operation_id"].as_str().unwrap();
    let history = history_details(&database, operation_id);
    assert_eq!(history["state"].as_str(), Some("failed"));
    assert_eq!(history["failed_items"].as_u64(), Some(1));
    assert_eq!(history["item_state_counts"]["failed"].as_u64(), Some(1));
}

#[test]
fn protected_targets_fail_before_fixture_execution_or_database_creation() {
    let temp = tempfile::tempdir().unwrap();
    let install = temp.path().join("shared-install");
    std::fs::create_dir_all(&install).unwrap();
    let mut fixture_document = operation_fixture(&install, "success", "success");
    let mut protected = package(SYSTEM_APP, "ProtectedSystem_fixturepub");
    protected["system_app"] = json!(true);
    protected["install_location"] = json!(r"C:\Windows\SystemApps\ProtectedSystem");
    for account in fixture_document["accounts"].as_array_mut().unwrap() {
        account["registrations"]
            .as_array_mut()
            .unwrap()
            .push(protected.clone());
    }
    let fixture = write_fixture(&temp, "operations.json", &fixture_document);
    let database = temp.path().join("history.db");
    let args = mutation_args("remove", &fixture, &database, &[SYSTEM_APP]);

    let (code, error, stdout) = cli_error(&args);
    assert_eq!(code, 4, "{error}");
    assert_eq!(error["error"]["class"].as_str(), Some("target_invalid"));
    assert!(
        error["error"]["message"]
            .as_str()
            .unwrap()
            .contains("SystemApps package removal is protected"),
        "{error}"
    );
    assert!(stdout.is_empty(), "unexpected stdout: {stdout}");
    assert!(
        !database.exists(),
        "protected target validation created a history database"
    );
}

#[test]
fn unapproved_dependency_cascade_fails_closed_but_explicit_batch_is_allowed() {
    let temp = tempfile::tempdir().unwrap();
    let install = temp.path().join("shared-install");
    std::fs::create_dir_all(&install).unwrap();
    let mut fixture_document = operation_fixture(&install, "success", "success");
    let dependency = package(DEPENDENCY_APP, "DependencyApp_fixturepub");
    let mut dependent = package(DEPENDENT_APP, "DependentApp_fixturepub");
    dependent["dependencies"] = json!([DEPENDENCY_APP]);
    for account in fixture_document["accounts"].as_array_mut().unwrap() {
        let registrations = account["registrations"].as_array_mut().unwrap();
        registrations.push(dependency.clone());
        registrations.push(dependent.clone());
    }
    insert_behavior(
        &mut fixture_document,
        "remove",
        DEPENDENT_APP,
        operation_behavior("success"),
    );
    insert_behavior(
        &mut fixture_document,
        "remove",
        DEPENDENCY_APP,
        operation_behavior("success"),
    );
    let fixture = write_fixture(&temp, "operations.json", &fixture_document);
    let database = temp.path().join("history.db");

    let unsafe_args = mutation_args("remove", &fixture, &database, &[DEPENDENT_APP]);
    let (code, error, stdout) = cli_error(&unsafe_args);
    assert_eq!(code, 4, "{error}");
    assert_eq!(error["error"]["class"].as_str(), Some("target_invalid"));
    assert!(
        error["error"]["message"]
            .as_str()
            .unwrap()
            .contains("unapproved dependency"),
        "{error}"
    );
    assert!(stdout.is_empty(), "unexpected stdout: {stdout}");
    assert!(
        !database.exists(),
        "dependency cascade validation created a history database"
    );

    let approved_batch_args = mutation_args(
        "remove",
        &fixture,
        &database,
        &[DEPENDENT_APP, DEPENDENCY_APP],
    );
    let output = cli_json(&approved_batch_args);
    assert_eq!(output["removal"]["completed_items"].as_u64(), Some(2));
    assert_eq!(output["removal"]["failed_items"].as_u64(), Some(0));
    let operation_id = output["removal"]["operation_id"].as_str().unwrap();
    let history = history_details(&database, operation_id);
    assert_eq!(history["state"].as_str(), Some("completed"));
    assert_eq!(history["total_items"].as_u64(), Some(2));
}

fn failed_store_app_error(
    stdout: &str,
    operation_key: &str,
) -> (serde_json::Value, serde_json::Value) {
    let output: serde_json::Value = serde_json::from_str(stdout).unwrap();
    assert_eq!(output[operation_key]["failed_items"].as_u64(), Some(1));
    let worker_error = output["items"][0]["payload"]["error"].clone();
    assert_eq!(
        worker_error["kind"].as_str(),
        Some("store_app_worker_failure"),
        "{worker_error}"
    );
    (output, worker_error["store_app_error"].clone())
}

#[test]
fn provisioning_change_is_never_reported_as_successful_removal_or_reset() {
    for (verb, operation_key) in [("remove", "removal"), ("reset", "reset")] {
        let temp = tempfile::tempdir().unwrap();
        let install = temp.path().join("shared-install");
        std::fs::create_dir_all(&install).unwrap();
        let fixture = write_fixture(
            &temp,
            "operations.json",
            &operation_fixture(&install, "provisioning_changed", "provisioning_changed"),
        );
        let database = temp.path().join("history.db");
        let mut args = mutation_args(verb, &fixture, &database, &[SHARED_APP]);
        if verb == "reset" {
            args.push("--confirm-data-loss".into());
        }

        let (code, error, stdout) = cli_error(&args);
        assert_eq!(code, 1, "{error}");
        assert_eq!(
            error["error"]["class"].as_str(),
            Some("operational_failure")
        );
        let (output, store_error) = failed_store_app_error(&stdout, operation_key);
        assert_eq!(
            store_error["kind"].as_str(),
            Some("store_app_provisioning_changed"),
            "{store_error}"
        );
        assert!(
            store_error["message"]
                .as_str()
                .unwrap()
                .contains("never requests deprovisioning"),
            "{store_error}"
        );
        assert_eq!(
            store_error["details"]["provisioning"]["verified_unchanged"].as_bool(),
            Some(false),
            "{store_error}"
        );
        assert_eq!(
            store_error["details"]["provisioning"]["exact_package_provisioned_before"].as_bool(),
            Some(true),
            "{store_error}"
        );
        assert_eq!(
            store_error["details"]["provisioning"]["exact_package_provisioned_after"].as_bool(),
            Some(false),
            "{store_error}"
        );

        let operation_id = output[operation_key]["operation_id"].as_str().unwrap();
        let history = history_details(&database, operation_id);
        assert_eq!(history["state"].as_str(), Some("failed"));
        assert_eq!(history["failed_items"].as_u64(), Some(1));
    }
}

#[test]
fn reset_that_removes_the_package_is_a_failure_not_a_reset() {
    let temp = tempfile::tempdir().unwrap();
    let install = temp.path().join("shared-install");
    std::fs::create_dir_all(&install).unwrap();
    let fixture = write_fixture(
        &temp,
        "operations.json",
        &operation_fixture(&install, "success", "reset_removed_package"),
    );
    let database = temp.path().join("history.db");
    let mut args = mutation_args("reset", &fixture, &database, &[SHARED_APP]);
    args.push("--confirm-data-loss".into());

    let (code, error, stdout) = cli_error(&args);
    assert_eq!(code, 1, "{error}");
    let (output, store_error) = failed_store_app_error(&stdout, "reset");
    assert_eq!(
        store_error["kind"].as_str(),
        Some("store_app_reset_removed_package"),
        "{store_error}"
    );
    assert!(
        store_error["message"]
            .as_str()
            .unwrap()
            .contains("behaved like removal"),
        "{store_error}"
    );
    let operation_id = output["reset"]["operation_id"].as_str().unwrap();
    let history = history_details(&database, operation_id);
    assert_eq!(history["state"].as_str(), Some("failed"));
}

#[test]
fn all_user_scope_requires_complete_and_consistent_account_evidence() {
    let temp = tempfile::tempdir().unwrap();
    let install = temp.path().join("shared-install");
    std::fs::create_dir_all(&install).unwrap();
    let mut inaccessible = operation_fixture(&install, "success", "success");
    inaccessible["accounts"][1]["query"] = json!({
        "state": "access_denied",
        "detail": "fixture access denied"
    });
    inaccessible["accounts"][1]["registrations"] = json!([]);
    let inaccessible_fixture = write_fixture(&temp, "inaccessible.json", &inaccessible);
    let inaccessible_database = temp.path().join("inaccessible-history.db");
    let mut args = mutation_args(
        "remove",
        &inaccessible_fixture,
        &inaccessible_database,
        &[SHARED_APP],
    );
    args.extend(["--all-users".into(), "--confirm-all-users".into()]);

    let (code, error, stdout) = cli_error(&args);
    assert_eq!(code, 5, "{error}");
    assert_eq!(error["error"]["class"].as_str(), Some("blocked_by_state"));
    assert!(
        error["error"]["message"]
            .as_str()
            .unwrap()
            .contains("inventory is incomplete"),
        "{error}"
    );
    assert!(stdout.is_empty(), "unexpected stdout: {stdout}");
    assert!(!inaccessible_database.exists());

    let mut mismatched = operation_fixture(&install, "success", "success");
    mismatched["accounts"][1]["registrations"][0]["version"] = json!("1.0.0.1");
    let mismatched_fixture = write_fixture(&temp, "mismatched.json", &mismatched);
    let mismatched_database = temp.path().join("mismatched-history.db");
    let mut args = mutation_args(
        "remove",
        &mismatched_fixture,
        &mismatched_database,
        &[SHARED_APP],
    );
    args.extend(["--all-users".into(), "--confirm-all-users".into()]);

    let (code, error, stdout) = cli_error(&args);
    assert_eq!(code, 4, "{error}");
    assert_eq!(error["error"]["class"].as_str(), Some("target_invalid"));
    assert!(
        error["error"]["message"]
            .as_str()
            .unwrap()
            .contains("identity evidence differs across accounts"),
        "{error}"
    );
    assert!(stdout.is_empty(), "unexpected stdout: {stdout}");
    assert!(!mismatched_database.exists());
}

#[test]
fn all_user_scope_is_rejected_on_windows_versions_before_remove_for_all_users() {
    let temp = tempfile::tempdir().unwrap();
    let install = temp.path().join("shared-install");
    std::fs::create_dir_all(&install).unwrap();
    let mut fixture_document = operation_fixture(&install, "success", "success");
    fixture_document["support"]["windows_build"] = json!(17_000);
    fixture_document["support"]["detail"] = json!("fixture pre-1809 platform");
    let fixture = write_fixture(&temp, "operations.json", &fixture_document);
    let database = temp.path().join("history.db");
    let mut args = mutation_args("remove", &fixture, &database, &[SHARED_APP]);
    args.extend(["--all-users".into(), "--confirm-all-users".into()]);

    let (code, error, stdout) = cli_error(&args);
    assert_eq!(code, 5, "{error}");
    assert_eq!(error["error"]["class"].as_str(), Some("blocked_by_state"));
    assert!(
        error["error"]["message"]
            .as_str()
            .unwrap()
            .contains("build 17763"),
        "{error}"
    );
    assert!(stdout.is_empty(), "unexpected stdout: {stdout}");
    assert!(!database.exists());
}

#[test]
fn removal_success_report_with_registration_still_present_fails_verification() {
    let temp = tempfile::tempdir().unwrap();
    let install = temp.path().join("shared-install");
    std::fs::create_dir_all(&install).unwrap();
    let fixture = write_fixture(
        &temp,
        "operations.json",
        &operation_fixture(&install, "post_operation_regression", "success"),
    );
    let database = temp.path().join("history.db");
    let args = mutation_args("remove", &fixture, &database, &[SHARED_APP]);

    let (code, error, stdout) = cli_error(&args);
    assert_eq!(code, 1, "{error}");
    let (output, store_error) = failed_store_app_error(&stdout, "removal");
    assert_eq!(
        store_error["kind"].as_str(),
        Some("store_app_post_operation_verification_failed"),
        "{store_error}"
    );
    assert!(
        store_error["message"]
            .as_str()
            .unwrap()
            .contains("still exists"),
        "{store_error}"
    );
    assert_eq!(
        store_error["details"]["remaining_user_sids"][0].as_str(),
        Some(LEFT_SID),
        "{store_error}"
    );
    let operation_id = output["removal"]["operation_id"].as_str().unwrap();
    let history = history_details(&database, operation_id);
    assert_eq!(history["state"].as_str(), Some("failed"));
}

#[test]
fn reset_process_failure_is_structured_without_claiming_async_deployment() {
    let temp = tempfile::tempdir().unwrap();
    let install = temp.path().join("shared-install");
    std::fs::create_dir_all(&install).unwrap();
    let fixture = write_fixture(
        &temp,
        "operations.json",
        &operation_fixture(&install, "success", "deployment_failure"),
    );
    let database = temp.path().join("history.db");
    let mut args = mutation_args("reset", &fixture, &database, &[SHARED_APP]);
    args.push("--confirm-data-loss".into());

    let (code, error, stdout) = cli_error(&args);
    assert_eq!(code, 1, "{error}");
    let (_output, store_error) = failed_store_app_error(&stdout, "reset");
    assert_eq!(
        store_error["kind"].as_str(),
        Some("store_app_deployment_failure"),
        "{store_error}"
    );
    assert_eq!(
        store_error["details"]["stage"].as_str(),
        Some("reset_process_exit"),
        "{store_error}"
    );
    let deployment = &store_error["deployment"];
    assert_eq!(deployment["asynchronous"].as_bool(), Some(false));
    assert_eq!(deployment["process_exit_code"].as_i64(), Some(1));
    assert!(
        deployment["stderr"]
            .as_str()
            .unwrap()
            .contains("fixture deployment failure"),
        "{deployment}"
    );
    assert!(
        deployment["method"]
            .as_str()
            .unwrap()
            .contains("Reset-AppxPackage"),
        "{deployment}"
    );
}

#[test]
fn mixed_batch_keeps_skips_in_use_errors_and_later_success_after_restart() {
    for all_users in [false, true] {
        let temp = tempfile::tempdir().unwrap();
        let database = temp.path().join("history.db");
        let mut document = operation_fixture(temp.path(), "deployment_failure", "success");
        let mut protected = package(SYSTEM_APP, "ProtectedSystem_fixturepub");
        protected["system_app"] = json!(true);
        for account in document["accounts"].as_array_mut().unwrap() {
            account["registrations"]
                .as_array_mut()
                .unwrap()
                .push(protected.clone());
        }
        let busy = &mut document["operation_simulation"]["remove"][SHARED_APP];
        busy["async_error_code"] = json!(0x8007_3D02_u32 as i32);
        busy["extended_error_code"] = busy["async_error_code"].clone();
        busy["error_text"] = json!("fixture package is in use");
        insert_behavior(
            &mut document,
            "remove",
            UNRELATED_APP,
            operation_behavior("success"),
        );
        let fixture = write_fixture(&temp, "mixed.json", &document);
        let packages = [SYSTEM_APP, SHARED_APP, UNRELATED_APP];
        let mut review = vec![
            "windows-apps".into(),
            "plan-remove".into(),
            "--inventory-fixture".into(),
            fixture.clone(),
        ];
        for name in packages {
            review.extend(["--package-full-name".into(), name.into()]);
        }
        let mut args = mutation_args("remove", &fixture, &database, &packages);
        if all_users {
            review.push("--all-users".into());
            args.extend(["--all-users".into(), "--confirm-all-users".into()]);
        }
        let plan = cli_json(&review);
        assert_eq!(plan["packages"][0]["package_full_name"], SYSTEM_APP);
        assert!(
            plan["packages"][0]["skip_reason"]
                .as_str()
                .unwrap()
                .contains("protected")
        );
        assert!(!database.exists());

        args.push("--scan-leftovers".into());
        let (code, error, stdout) = cli_error(&args);
        assert_eq!(code, 1, "{error}");
        let output: serde_json::Value = serde_json::from_str(&stdout).unwrap();
        assert_eq!(output["fixture_backed_simulation"], true);
        assert_eq!(output["skipped_items"], 1);
        assert_eq!(output["removal"]["completed_items"], 1);
        assert_eq!(output["removal"]["failed_items"], 1);
        assert_eq!(output["leftover_scan"]["skipped"], true);

        let id = output["removal"]["operation_id"].as_str().unwrap();
        let history = history_details(&database, id);
        assert_eq!(history["state"], "failed");
        assert_eq!(
            history["account_scope"],
            if all_users { "AllUsers" } else { "CurrentUser" }
        );
        assert_eq!(history["unfinished_items"], 0);
        assert_eq!(
            history["item_state_counts"],
            json!({"skipped":1,"completed":1,"failed":1})
        );
        for item in history["items"].as_array().unwrap() {
            let outcome = &item["package_outcome"];
            let original = output["items"]
                .as_array()
                .unwrap()
                .iter()
                .find(|row| row["item_key"] == item["item_key"])
                .unwrap();
            assert_eq!(original["payload"], *outcome);
            match item["state"].as_str().unwrap() {
                "skipped" => {
                    assert_eq!(
                        item["target"]["StoreAppPackageSkipped"]["package_full_name"],
                        SYSTEM_APP
                    );
                    assert_eq!(outcome["stage"], "preflight");
                }
                "failed" => {
                    assert_eq!(
                        item["target"]["StoreAppPackage"]["package_full_name"],
                        SHARED_APP
                    );
                    assert_eq!(
                        outcome["error"]["store_app_error"]["deployment"]["extended_error_code"]["hex"],
                        "0x80073D02"
                    );
                }
                "completed" => {
                    assert_eq!(
                        item["target"]["StoreAppPackage"]["package_full_name"],
                        UNRELATED_APP
                    );
                    assert_eq!(
                        outcome["result"]["registered_accounts_before"],
                        if all_users { 2 } else { 1 }
                    );
                    assert_eq!(outcome["result"]["registered_accounts_after"], 0);
                }
                other => panic!("unexpected state {other}"),
            }
        }
        verify_interrupted_batch(&database, id, &history);
    }
}

#[test]
fn skipped_package_cannot_authorize_dependency_cascade() {
    let temp = tempfile::tempdir().unwrap();
    let database = temp.path().join("history.db");
    let mut document = operation_fixture(temp.path(), "success", "success");
    let registrations = &mut document["accounts"][0]["registrations"];
    registrations[0]["dependencies"] = json!([UNRELATED_APP]);
    registrations[1]["non_removable"] = json!(true);
    let fixture = write_fixture(&temp, "cascade.json", &document);
    let args = mutation_args("remove", &fixture, &database, &[SHARED_APP, UNRELATED_APP]);
    let (code, error, _) = cli_error(&args);
    assert_eq!(code, 4, "{error}");
    assert!(
        error["error"]["message"]
            .as_str()
            .unwrap()
            .contains("unapproved dependency")
    );
    assert!(!database.exists());
}

// Model a crash after the three durable CLI outcomes and while a fourth
// package is in progress. Only the synthetic fourth target may be dispatched.
fn verify_interrupted_batch(database: &Path, id: &str, history: &serde_json::Value) {
    use wcleaner_core::{Approval, CleanupTarget};
    use wcleaner_storage::{OperationItemState, OperationState, Store};

    struct FixtureExecutor;
    impl wcleaner_engine::ItemExecutor for FixtureExecutor {
        fn execute(&mut self, target: &CleanupTarget) -> Result<serde_json::Value, String> {
            assert!(
                matches!(target, CleanupTarget::StoreAppPackage { package_full_name, .. }
                if package_full_name == DEPENDENT_APP),
                "replayed {target:?}"
            );
            Ok(json!({"simulated_fixture_execution":true}))
        }
    }

    let mut store = Store::open(database).unwrap();
    let mut plan = store.operation_plan(id).unwrap().unwrap();
    plan.id = "interrupted-batch".into();
    let pending = CleanupTarget::StoreAppPackage {
        package_full_name: DEPENDENT_APP.into(),
        expected_identity_sha256: "a".repeat(64),
    };
    plan.targets.push(pending.clone());
    let now = plan.created_epoch_seconds + 10;
    store
        .record_operation(&plan, OperationState::Running, now)
        .unwrap();
    for item in history["items"].as_array().unwrap() {
        let target = serde_json::from_value(item["target"].clone()).unwrap();
        let state = match item["state"].as_str().unwrap() {
            "completed" => OperationItemState::Completed,
            "failed" => OperationItemState::Failed,
            "skipped" => OperationItemState::Skipped,
            other => panic!("unexpected state {other}"),
        };
        store
            .record_item_checkpoint(&plan.id, &target, state, &item["package_outcome"], now)
            .unwrap();
    }
    store
        .record_item_checkpoint(
            &plan.id,
            &pending,
            OperationItemState::InProgress,
            &json!({}),
            now,
        )
        .unwrap();
    drop(store);

    let recovered = cli_json(&[
        "recover".into(),
        "reconcile".into(),
        "--database".into(),
        database.display().to_string(),
    ]);
    assert_eq!(recovered[0]["interrupted_items"], 1);
    let approval = Approval {
        operation_id: plan.id.clone(),
        plan_fingerprint: plan.fingerprint(),
        account_scope: plan.account_scope.clone(),
        granted_by_sid: plan.requested_by_sid.clone(),
        expires_epoch_seconds: now + 300,
    };
    let mut store = Store::open(database).unwrap();
    let report = wcleaner_engine::resume_interrupted_operation(
        &mut store,
        &plan.id,
        &approval,
        &mut FixtureExecutor,
        &mut || false,
        now + 1,
    )
    .unwrap();
    assert_eq!(report.completed_items, 2);
    assert_eq!(report.failed_items, 1);
    drop(store);
    let resumed = history_details(database, &plan.id);
    assert_eq!(resumed["state"], "failed");
    assert_eq!(
        resumed["item_state_counts"],
        json!({"skipped":1,"completed":2,"failed":1})
    );
}

#[test]
fn protected_dependent_keeps_its_dependency_without_blocking_independent_packages() {
    let temp = tempfile::tempdir().unwrap();
    let database = temp.path().join("history.db");
    let mut document = operation_fixture(temp.path(), "success", "success");
    let mut protected = package(SYSTEM_APP, "ProtectedSystem_fixturepub");
    protected["system_app"] = json!(true);
    protected["dependencies"] = json!([UNRELATED_APP]);
    document["accounts"][0]["registrations"]
        .as_array_mut()
        .unwrap()
        .push(protected);
    let fixture = write_fixture(&temp, "dependent.json", &document);
    let args = mutation_args(
        "remove",
        &fixture,
        &database,
        &[UNRELATED_APP, SYSTEM_APP, SHARED_APP],
    );
    let output = cli_json(&args);
    assert_eq!(output["skipped_items"], 2);
    assert_eq!(output["removal"]["completed_items"], 1);
    let completed = output["items"]
        .as_array()
        .unwrap()
        .iter()
        .find(|item| item["state"] == "completed")
        .unwrap();
    assert_eq!(
        completed["payload"]["result"]["approved_batch_package_full_names"],
        json!([SHARED_APP])
    );
}

#[test]
fn restart_after_verification_failure_preserves_the_queue_stop() {
    struct NoDispatch;
    impl wcleaner_engine::ItemExecutor for NoDispatch {
        fn execute(
            &mut self,
            target: &wcleaner_core::CleanupTarget,
        ) -> Result<serde_json::Value, String> {
            panic!("unexpected dispatch after verification failure: {target:?}")
        }
    }

    let temp = tempfile::tempdir().unwrap();
    let database = temp.path().join("history.db");
    let mut document = operation_fixture(temp.path(), "post_operation_regression", "success");
    insert_behavior(
        &mut document,
        "remove",
        UNRELATED_APP,
        operation_behavior("success"),
    );
    let fixture = write_fixture(&temp, "verification.json", &document);
    let args = mutation_args("remove", &fixture, &database, &[SHARED_APP, UNRELATED_APP]);
    let (code, error, stdout) = cli_error(&args);
    assert_eq!(code, 1, "{error}");
    let output: serde_json::Value = serde_json::from_str(&stdout).unwrap();
    let id = output["removal"]["operation_id"].as_str().unwrap();
    let before = history_details(&database, id);
    assert_eq!(
        before["item_state_counts"],
        json!({"failed":1, "pending":1})
    );

    // Recreate the window between writing the failed item and finalizing the queue.
    let mut store = wcleaner_storage::Store::open(&database).unwrap();
    let plan = store.operation_plan(id).unwrap().unwrap();
    let now = plan.created_epoch_seconds + 10;
    store
        .update_operation_state(
            id,
            wcleaner_storage::OperationState::Running,
            &json!({}),
            now,
        )
        .unwrap();
    drop(store);
    let mut store = wcleaner_storage::Store::open(&database).unwrap();
    wcleaner_engine::reconcile_startup(&mut store, now + 1).unwrap();
    let approval = wcleaner_core::Approval {
        operation_id: id.into(),
        plan_fingerprint: plan.fingerprint(),
        account_scope: plan.account_scope,
        granted_by_sid: plan.requested_by_sid,
        expires_epoch_seconds: now + 300,
    };
    let report = wcleaner_engine::resume_interrupted_operation(
        &mut store,
        id,
        &approval,
        &mut NoDispatch,
        &mut || false,
        now + 2,
    )
    .unwrap();
    assert_eq!(report.failed_items, 1);
    drop(store);
    let after = history_details(&database, id);
    assert_eq!(after["state"], "failed");
    assert_eq!(after["items"], before["items"]);
}
