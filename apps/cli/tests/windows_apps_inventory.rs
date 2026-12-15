#![cfg(windows)]

use serde_json::json;
use std::process::Command;

const LEFT_SID: &str = "S-1-5-21-1000000001-1000000002-1000000003-1001";
const RIGHT_SID: &str = "S-1-5-21-1000000001-1000000002-1000000003-1002";
const SHARED_APP: &str = "SharedApp_1.0.0.0_x64__fixturepub";
const FRAMEWORK_APP: &str = "FixtureFramework_1.0.0.0_neutral__fwpub";
const SYSTEM_APP: &str = "ProtectedSystem_1.0.0.0_x64__fixturepub";
const RESOURCE_APP: &str = "ProtectedResource_1.0.0.0_x64__fixturepub";
const NON_REMOVABLE_APP: &str = "ProtectedNonRemovable_1.0.0.0_x64__fixturepub";
const UNKNOWN_EVIDENCE_APP: &str = "UnknownEvidence_1.0.0.0_x64__fixturepub";

fn cli_output(args: &[&str]) -> std::process::Output {
    Command::new(env!("CARGO_BIN_EXE_wcleaner-cli"))
        .args(args)
        .output()
        .unwrap()
}

fn cli_json(args: &[&str]) -> serde_json::Value {
    let output = cli_output(args);
    assert!(
        output.status.success(),
        "CLI failed: status={:?}\nstdout={}\nstderr={}",
        output.status,
        String::from_utf8_lossy(&output.stdout),
        String::from_utf8_lossy(&output.stderr)
    );
    serde_json::from_slice(&output.stdout).unwrap()
}

fn cli_error(args: &[&str]) -> (i32, serde_json::Value) {
    let output = cli_output(args);
    assert!(
        !output.status.success(),
        "CLI unexpectedly succeeded: stdout={}",
        String::from_utf8_lossy(&output.stdout)
    );
    (
        output.status.code().unwrap_or(-1),
        serde_json::from_slice(&output.stderr).unwrap(),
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

fn rich_inventory_fixture() -> serde_json::Value {
    let shared = package(SHARED_APP, "SharedApp_fixturepub");
    let left_only = package(
        "LeftOnlyApp_1.0.0.0_x64__fixturepub",
        "LeftOnlyApp_fixturepub",
    );
    let mut framework = package(FRAMEWORK_APP, "FixtureFramework_fwpub");
    framework["framework"] = json!(true);
    framework["architecture"] = json!("neutral");
    let mut dependent = package(
        "DependentApp_1.0.0.0_x64__fixturepub",
        "DependentApp_fixturepub",
    );
    dependent["dependencies"] = json!([FRAMEWORK_APP]);
    let mut bundle = package("BundleApp_1.0.0.0_x64__fixturepub", "BundleApp_fixturepub");
    bundle["bundle"] = json!(true);
    let mut system = package(SYSTEM_APP, "ProtectedSystem_fixturepub");
    system["system_app"] = json!(true);
    system["install_location"] = json!(r"C:\Windows\SystemApps\ProtectedSystem");
    let mut resource = package(RESOURCE_APP, "ProtectedResource_fixturepub");
    resource["resource_package"] = json!(true);
    let mut non_removable = package(NON_REMOVABLE_APP, "ProtectedNonRemovable_fixturepub");
    non_removable["non_removable"] = json!(true);
    let mut unknown = package(UNKNOWN_EVIDENCE_APP, "UnknownEvidence_fixturepub");
    unknown["non_removable_known"] = json!(false);
    let provisioned_only = package(
        "ProvisionedOnly_2.0.0.0_x64__fixturepub",
        "ProvisionedOnly_fixturepub",
    );

    json!({
        "schema_version": 1,
        "support": supported_platform(),
        "current_user_security_id": LEFT_SID,
        "accounts": [
            account(LEFT_SID, true, vec![
                shared.clone(),
                left_only,
                framework.clone(),
                dependent,
                bundle,
                system,
                resource,
                non_removable,
                unknown,
            ]),
            account(RIGHT_SID, false, vec![shared.clone()]),
        ],
        "provisioned": {
            "query": query_ok(),
            "packages": [shared, provisioned_only, framework],
        }
    })
}

fn comparison_inventory_fixture() -> serde_json::Value {
    json!({
        "schema_version": 1,
        "support": supported_platform(),
        "current_user_security_id": LEFT_SID,
        "accounts": [
            account(LEFT_SID, true, vec![
                package(SHARED_APP, "SharedApp_fixturepub"),
                package("LeftOnlyApp_1.0.0.0_x64__fixturepub", "LeftOnlyApp_fixturepub"),
                package("VersionedApp_1.0.0.0_x64__fixturepub", "VersionedApp_fixturepub"),
            ]),
            account(RIGHT_SID, false, vec![
                package(SHARED_APP, "SharedApp_fixturepub"),
                package("RightOnlyApp_1.0.0.0_x64__fixturepub", "RightOnlyApp_fixturepub"),
                package("VersionedApp_2.0.0.0_x64__fixturepub", "VersionedApp_fixturepub"),
            ]),
        ]
    })
}

fn family<'a>(inventory: &'a serde_json::Value, family_name: &str) -> &'a serde_json::Value {
    inventory
        .get("families")
        .and_then(serde_json::Value::as_array)
        .unwrap()
        .iter()
        .find(|family| {
            family
                .get("package_family_name")
                .and_then(serde_json::Value::as_str)
                == Some(family_name)
        })
        .unwrap_or_else(|| panic!("missing family {family_name}: {inventory}"))
}

fn string_array(value: &serde_json::Value, key: &str) -> Vec<String> {
    value
        .get(key)
        .and_then(serde_json::Value::as_array)
        .unwrap_or_else(|| panic!("missing array field {key}: {value}"))
        .iter()
        .filter_map(|entry| entry.as_str().map(str::to_string))
        .collect()
}

#[test]
fn inventory_fixture_separates_active_registrations_provisioning_and_package_shapes() {
    let temp = tempfile::tempdir().unwrap();
    let document = rich_inventory_fixture();
    let fixture = write_fixture(&temp, "inventory.json", &document);
    let before = std::fs::read_to_string(&fixture).unwrap();

    let inventory = cli_json(&[
        "windows-apps",
        "inventory",
        "--include-provisioned",
        "--inventory-fixture",
        &fixture,
    ]);

    assert_eq!(
        inventory.get("schema_version").and_then(|v| v.as_u64()),
        Some(1)
    );
    assert_eq!(
        inventory.get("source").and_then(|v| v.as_str()),
        Some("fixture-json")
    );
    assert!(
        inventory
            .get("support")
            .and_then(|v| v.get("package_manager_supported"))
            .and_then(serde_json::Value::as_bool)
            .unwrap()
    );
    assert_eq!(
        inventory
            .get("accounts")
            .and_then(serde_json::Value::as_array)
            .map(Vec::len),
        Some(2)
    );
    assert_eq!(
        inventory
            .get("provisioned")
            .and_then(|v| v.get("packages"))
            .and_then(serde_json::Value::as_array)
            .map(Vec::len),
        Some(3)
    );

    let shared_family = family(&inventory, "SharedApp_fixturepub");
    assert_eq!(
        shared_family
            .get("active_registrations")
            .and_then(serde_json::Value::as_array)
            .map(Vec::len),
        Some(2)
    );
    assert_eq!(
        string_array(shared_family, "provisioned_package_full_names"),
        vec![SHARED_APP.to_string()]
    );

    let provisioned_only_family = family(&inventory, "ProvisionedOnly_fixturepub");
    assert_eq!(
        provisioned_only_family
            .get("active_registrations")
            .and_then(serde_json::Value::as_array)
            .map(Vec::len),
        Some(0)
    );
    assert_eq!(
        string_array(provisioned_only_family, "provisioned_package_full_names"),
        vec!["ProvisionedOnly_2.0.0.0_x64__fixturepub".to_string()]
    );

    let framework_family = family(&inventory, "FixtureFramework_fwpub");
    assert_eq!(
        string_array(framework_family, "framework_package_full_names"),
        vec![FRAMEWORK_APP.to_string()]
    );
    assert!(
        string_array(framework_family, "protected_package_full_names")
            .contains(&FRAMEWORK_APP.to_string())
    );

    let bundle_family = family(&inventory, "BundleApp_fixturepub");
    assert_eq!(
        string_array(bundle_family, "bundle_package_full_names"),
        vec!["BundleApp_1.0.0.0_x64__fixturepub".to_string()]
    );

    let dependent_family = family(&inventory, "DependentApp_fixturepub");
    let dependency_edges = dependent_family
        .get("dependency_edges")
        .and_then(serde_json::Value::as_array)
        .unwrap();
    assert!(dependency_edges.iter().any(|edge| {
        edge.get("package_full_name").and_then(|v| v.as_str())
            == Some("DependentApp_1.0.0.0_x64__fixturepub")
            && edge
                .get("dependency_package_full_name")
                .and_then(|v| v.as_str())
                == Some(FRAMEWORK_APP)
    }));

    let unknown_family = family(&inventory, "UnknownEvidence_fixturepub");
    assert_eq!(
        string_array(
            unknown_family,
            "protection_evidence_incomplete_package_full_names"
        ),
        vec![UNKNOWN_EVIDENCE_APP.to_string()]
    );
    assert!(
        !string_array(unknown_family, "protected_package_full_names")
            .contains(&UNKNOWN_EVIDENCE_APP.to_string())
    );

    let list = cli_json(&[
        "windows-apps",
        "list",
        "--match",
        "SharedApp*",
        "--inventory-fixture",
        &fixture,
    ]);
    let list_entries = list.as_array().unwrap();
    assert_eq!(list_entries.len(), 1);
    assert_eq!(
        list_entries[0]
            .get("package_full_name")
            .and_then(|v| v.as_str()),
        Some(SHARED_APP)
    );
    assert_eq!(
        list_entries[0]
            .get("package_family_name")
            .and_then(|v| v.as_str()),
        Some("SharedApp_fixturepub")
    );

    assert_eq!(std::fs::read_to_string(&fixture).unwrap(), before);
}

#[test]
fn compare_accounts_fixture_reports_same_left_only_right_only_and_different_registrations() {
    let temp = tempfile::tempdir().unwrap();
    let fixture = write_fixture(&temp, "comparison.json", &comparison_inventory_fixture());

    let comparison = cli_json(&[
        "windows-apps",
        "compare-accounts",
        "--left-user-sid",
        LEFT_SID,
        "--right-user-sid",
        RIGHT_SID,
        "--inventory-fixture",
        &fixture,
    ]);

    assert_eq!(
        comparison
            .get("same_family_count")
            .and_then(serde_json::Value::as_u64),
        Some(1)
    );
    assert_eq!(
        comparison
            .get("left_only_family_count")
            .and_then(serde_json::Value::as_u64),
        Some(1)
    );
    assert_eq!(
        comparison
            .get("right_only_family_count")
            .and_then(serde_json::Value::as_u64),
        Some(1)
    );
    assert_eq!(
        comparison
            .get("different_family_count")
            .and_then(serde_json::Value::as_u64),
        Some(1)
    );
    let rows = comparison
        .get("rows")
        .and_then(serde_json::Value::as_array)
        .unwrap();
    for (family_name, relationship) in [
        ("SharedApp_fixturepub", "same_registrations"),
        ("LeftOnlyApp_fixturepub", "left_only"),
        ("RightOnlyApp_fixturepub", "right_only"),
        ("VersionedApp_fixturepub", "different"),
    ] {
        let row = rows
            .iter()
            .find(|row| {
                row.get("package_family_name").and_then(|v| v.as_str()) == Some(family_name)
            })
            .unwrap_or_else(|| panic!("missing comparison row {family_name}"));
        assert_eq!(
            row.get("relationship").and_then(|v| v.as_str()),
            Some(relationship)
        );
    }
}

#[test]
fn pre_19041_provisioned_state_is_separate_from_active_inventory() {
    let temp = tempfile::tempdir().unwrap();
    let mut document = rich_inventory_fixture();
    document["support"]["windows_build"] = json!(17763);
    document["support"]["provisioned_packages_supported"] = json!(false);
    document["support"]["detail"] =
        json!("fixture active inventory supported before Windows 10 2004");
    document["provisioned"]["query"] = json!({
        "state": "unsupported",
        "detail": "FindProvisionedPackages requires build 19041"
    });
    document["provisioned"]["packages"] = json!([]);
    let fixture = write_fixture(&temp, "pre-2004.json", &document);

    let inventory = cli_json(&[
        "windows-apps",
        "inventory",
        "--include-provisioned",
        "--inventory-fixture",
        &fixture,
    ]);
    assert_eq!(
        inventory
            .get("support")
            .and_then(|v| v.get("package_manager_supported"))
            .and_then(serde_json::Value::as_bool),
        Some(true)
    );
    assert_eq!(
        inventory
            .get("provisioned")
            .and_then(|v| v.get("query"))
            .and_then(|v| v.get("state"))
            .and_then(serde_json::Value::as_str),
        Some("unsupported")
    );
    assert!(
        inventory
            .get("accounts")
            .and_then(serde_json::Value::as_array)
            .unwrap()
            .iter()
            .all(|account| account
                .get("query")
                .and_then(|query| query.get("state"))
                .and_then(serde_json::Value::as_str)
                == Some("ok"))
    );
}

#[test]
fn incomplete_account_inventory_fails_comparison_closed() {
    let temp = tempfile::tempdir().unwrap();
    let mut document = comparison_inventory_fixture();
    document["accounts"][1]["query"] = json!({
        "state": "access_denied",
        "detail": "fixture access denied"
    });
    document["accounts"][1]["registrations"] = json!([]);
    let fixture = write_fixture(&temp, "partial-comparison.json", &document);

    let (code, error) = cli_error(&[
        "windows-apps",
        "compare-accounts",
        "--left-user-sid",
        LEFT_SID,
        "--right-user-sid",
        RIGHT_SID,
        "--inventory-fixture",
        &fixture,
    ]);
    assert_eq!(code, 5, "{error}");
    assert_eq!(
        error
            .get("error")
            .and_then(|value| value.get("class"))
            .and_then(serde_json::Value::as_str),
        Some("blocked_by_state")
    );
    let message = error
        .get("error")
        .and_then(|value| value.get("message"))
        .and_then(serde_json::Value::as_str)
        .unwrap_or_default();
    assert!(
        message.contains("registration inventory is incomplete"),
        "{message}"
    );
}

#[test]
fn plan_remove_fixture_protects_required_package_shapes_and_unknown_protection_evidence() {
    let temp = tempfile::tempdir().unwrap();
    let fixture = write_fixture(&temp, "inventory.json", &rich_inventory_fixture());

    for (package_full_name, expected) in [
        (FRAMEWORK_APP, "framework package removal is protected"),
        (RESOURCE_APP, "resource package removal is protected"),
        (SYSTEM_APP, "SystemApps package removal is protected"),
        (NON_REMOVABLE_APP, "marked non-removable"),
        (
            UNKNOWN_EVIDENCE_APP,
            "non-removable package evidence is unavailable",
        ),
    ] {
        let (code, error) = cli_error(&[
            "windows-apps",
            "plan-remove",
            "--package-full-name",
            package_full_name,
            "--inventory-fixture",
            &fixture,
        ]);
        assert_eq!(code, 4, "{package_full_name}: {error}");
        let message = error
            .get("error")
            .and_then(|value| value.get("message"))
            .and_then(serde_json::Value::as_str)
            .unwrap_or_default();
        assert!(
            message.contains(expected),
            "{package_full_name}: expected {expected:?} in {message:?}"
        );
    }

    let plan = cli_json(&[
        "windows-apps",
        "plan-remove",
        "--package-full-name",
        SHARED_APP,
        "--inventory-fixture",
        &fixture,
    ]);
    assert_eq!(
        plan.get("scan_only").and_then(serde_json::Value::as_bool),
        Some(true)
    );
    assert_eq!(
        plan.get("mutation_enabled")
            .and_then(serde_json::Value::as_bool),
        Some(false)
    );
    let packages = plan
        .get("packages")
        .and_then(serde_json::Value::as_array)
        .unwrap();
    assert_eq!(packages.len(), 1);
    assert_eq!(
        packages[0]
            .get("package_full_name")
            .and_then(|v| v.as_str()),
        Some(SHARED_APP)
    );
    assert_eq!(
        packages[0]
            .get("current_user_registration")
            .and_then(serde_json::Value::as_bool),
        Some(true)
    );
    assert_eq!(
        packages[0]
            .get("provisioning_unchanged")
            .and_then(serde_json::Value::as_bool),
        Some(true)
    );
    let identity_sha256 = packages[0]
        .get("identity_sha256")
        .and_then(serde_json::Value::as_str)
        .unwrap()
        .to_string();

    let mut changed_status = rich_inventory_fixture();
    for registration in changed_status["accounts"][0]["registrations"]
        .as_array_mut()
        .unwrap()
    {
        if registration["package_full_name"].as_str() == Some(SHARED_APP) {
            registration["status_ok"] = json!(false);
            registration["status_details"] = json!(["modified"]);
        }
    }
    let changed_fixture = write_fixture(&temp, "changed-status.json", &changed_status);
    let changed_plan = cli_json(&[
        "windows-apps",
        "plan-remove",
        "--package-full-name",
        SHARED_APP,
        "--inventory-fixture",
        &changed_fixture,
    ]);
    let changed_identity = changed_plan["packages"][0]
        .get("identity_sha256")
        .and_then(serde_json::Value::as_str);
    assert_eq!(
        changed_identity,
        Some(identity_sha256.as_str()),
        "volatile runtime status must not invalidate the approved package identity"
    );
}

#[test]
fn unsupported_platform_fixture_is_explicit_and_compare_fails_closed() {
    let temp = tempfile::tempdir().unwrap();
    let unsupported_query = json!({
        "state": "unsupported",
        "detail": "fixture unsupported OS"
    });
    let document = json!({
        "schema_version": 1,
        "support": {
            "windows_major": 6,
            "windows_minor": 3,
            "windows_build": 9600,
            "product_name": "Unsupported fixture OS",
            "edition_id": "FixtureEdition",
            "installation_type": "Client",
            "package_manager_supported": false,
            "provisioned_packages_supported": false,
            "detail": "fixture unsupported OS version/edition"
        },
        "current_user_security_id": LEFT_SID,
        "accounts": [
            {
                "user_security_id": LEFT_SID,
                "current_user": true,
                "query": unsupported_query,
                "registrations": []
            },
            {
                "user_security_id": RIGHT_SID,
                "current_user": false,
                "query": unsupported_query,
                "registrations": []
            }
        ],
        "provisioned": {
            "query": unsupported_query,
            "packages": []
        }
    });
    let fixture = write_fixture(&temp, "unsupported.json", &document);

    let inventory = cli_json(&[
        "windows-apps",
        "inventory",
        "--include-provisioned",
        "--inventory-fixture",
        &fixture,
    ]);
    assert_eq!(
        inventory
            .get("support")
            .and_then(|v| v.get("package_manager_supported"))
            .and_then(serde_json::Value::as_bool),
        Some(false)
    );
    assert_eq!(
        inventory
            .get("support")
            .and_then(|v| v.get("edition_id"))
            .and_then(serde_json::Value::as_str),
        Some("FixtureEdition")
    );
    assert!(
        inventory
            .get("accounts")
            .and_then(serde_json::Value::as_array)
            .unwrap()
            .iter()
            .all(|account| account
                .get("query")
                .and_then(|query| query.get("state"))
                .and_then(serde_json::Value::as_str)
                == Some("unsupported"))
    );

    let (code, error) = cli_error(&[
        "windows-apps",
        "compare-accounts",
        "--left-user-sid",
        LEFT_SID,
        "--right-user-sid",
        RIGHT_SID,
        "--inventory-fixture",
        &fixture,
    ]);
    assert_eq!(code, 5, "{error}");
    assert_eq!(
        error
            .get("error")
            .and_then(|value| value.get("class"))
            .and_then(serde_json::Value::as_str),
        Some("blocked_by_state")
    );
}

#[test]
fn malformed_inventory_fixture_is_rejected_before_any_package_operation() {
    let temp = tempfile::tempdir().unwrap();
    let mut malformed = rich_inventory_fixture();
    let duplicate = malformed["accounts"][0]["registrations"][0].clone();
    malformed["accounts"][0]["registrations"]
        .as_array_mut()
        .unwrap()
        .push(duplicate);
    let fixture = write_fixture(&temp, "malformed.json", &malformed);

    let (code, error) = cli_error(&["windows-apps", "inventory", "--inventory-fixture", &fixture]);
    assert_eq!(code, 4, "{error}");
    assert_eq!(
        error
            .get("error")
            .and_then(|value| value.get("class"))
            .and_then(serde_json::Value::as_str),
        Some("target_invalid")
    );
    let message = error
        .get("error")
        .and_then(|value| value.get("message"))
        .and_then(serde_json::Value::as_str)
        .unwrap_or_default();
    assert!(
        message.contains("duplicate active registration"),
        "{message}"
    );
}
