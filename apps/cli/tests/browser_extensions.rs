#![cfg(windows)]

use std::path::{Path, PathBuf};
use std::process::Command;

const NO_RUNNING_PROCESSES: &str = ";";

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

fn cli_output_with_browser_roots(
    args: &[String],
    local_app_data: &Path,
    roaming_app_data: &Path,
) -> std::process::Output {
    cli_output_with_browser_roots_and_processes(
        args,
        local_app_data,
        roaming_app_data,
        NO_RUNNING_PROCESSES,
    )
}

fn cli_output_with_browser_roots_and_processes(
    args: &[String],
    local_app_data: &Path,
    roaming_app_data: &Path,
    running_processes: &str,
) -> std::process::Output {
    let local_app_data = canonical_fixture_path(local_app_data);
    let roaming_app_data = canonical_fixture_path(roaming_app_data);
    Command::new(env!("CARGO_BIN_EXE_wcleaner-cli"))
        .args(args)
        .env("LOCALAPPDATA", &local_app_data)
        .env("APPDATA", &roaming_app_data)
        .env(
            "WCLEANER_BACKUP_VAULT",
            local_app_data.join("fixture-vault"),
        )
        .env(
            wcleaner_windows::TEST_RUNNING_PROCESSES_ENV,
            running_processes,
        )
        .output()
        .unwrap()
}

fn cli_json_with_browser_roots(
    args: &[String],
    local_app_data: &Path,
    roaming_app_data: &Path,
) -> serde_json::Value {
    let output = cli_output_with_browser_roots(args, local_app_data, roaming_app_data);
    assert!(
        output.status.success(),
        "CLI failed: status={:?}\nstdout={}\nstderr={}",
        output.status,
        String::from_utf8_lossy(&output.stdout),
        String::from_utf8_lossy(&output.stderr)
    );
    serde_json::from_slice(&output.stdout).unwrap()
}

fn write_firefox_profile(roaming_app_data: &Path, profile_id: &str, extensions: &[(&str, &str)]) {
    let root = roaming_app_data
        .join("Mozilla")
        .join("Firefox")
        .join("Profiles")
        .join(profile_id);
    std::fs::create_dir_all(&root).unwrap();
    let addons = extensions
        .iter()
        .map(|(id, name)| {
            serde_json::json!({
                "id": id,
                "type": "extension",
                "active": true,
                "location": "app-profile",
                "version": "1.0",
                "path": format!("extensions/{id}.xpi"),
                "defaultLocale": {"name": name}
            })
        })
        .collect::<Vec<_>>();
    std::fs::write(
        root.join("extensions.json"),
        serde_json::json!({"addons": addons}).to_string(),
    )
    .unwrap();
}

#[test]
fn revo_browser_extension_alias_plans_exact_default_profile_batch_read_only() {
    let temp = tempfile::tempdir().unwrap();
    let local = temp.path().join("local");
    let roaming = temp.path().join("roaming");
    write_firefox_profile(
        &roaming,
        "abc.default-release",
        &[
            ("tabmix@example.invalid", "Tab Mix"),
            ("builtwith@example.invalid", "BuiltWith"),
            ("control@example.invalid", "Control"),
        ],
    );
    write_firefox_profile(
        &roaming,
        "xyz.custom",
        &[("other-tabmix@example.invalid", "Tab Mix")],
    );

    let plan = cli_json_with_browser_roots(
        &["/be".into(), "Tab Mix;BuiltWith".into(), "/firefox".into()],
        &local,
        &roaming,
    );
    assert_eq!(plan["read_only"].as_bool(), Some(true));
    assert_eq!(plan["mutation_enabled"].as_bool(), Some(false));
    assert_eq!(plan["extension_count"].as_u64(), Some(2));
    let ids = plan["extensions"]
        .as_array()
        .unwrap()
        .iter()
        .filter_map(|plan| plan["extension"]["extension_id"].as_str())
        .collect::<Vec<_>>();
    assert_eq!(
        ids,
        vec!["tabmix@example.invalid", "builtwith@example.invalid"],
        "{plan}"
    );
    assert!(
        !plan.to_string().contains("other-tabmix@example.invalid"),
        "non-default profile extension entered the default-profile batch: {plan}"
    );

    let explicit = cli_json_with_browser_roots(
        &[
            "/be".into(),
            "Tab Mix".into(),
            "/firefox".into(),
            "abc.default-release".into(),
        ],
        &local,
        &roaming,
    );
    assert_eq!(explicit["extension_count"].as_u64(), Some(1));
    assert_eq!(
        explicit["extensions"][0]["extension"]["extension_id"].as_str(),
        Some("tabmix@example.invalid")
    );

    let by_stable_id = cli_json_with_browser_roots(
        &[
            "browser".into(),
            "extension-plan".into(),
            "--stable-id".into(),
            "firefox|abc.default-release|tabmix@example.invalid".into(),
        ],
        &local,
        &roaming,
    );
    assert_eq!(by_stable_id["extension_count"].as_u64(), Some(1));
    assert_eq!(
        by_stable_id["extension"]["extension_id"].as_str(),
        Some("tabmix@example.invalid")
    );
    assert!(
        by_stable_id.get("removal_assessment").is_some(),
        "single stable-id output lost its original top-level assessment shape: {by_stable_id}"
    );

    let missing_consent = cli_output_with_browser_roots(
        &[
            "/be".into(),
            "Tab Mix".into(),
            "/firefox".into(),
            "--execute".into(),
        ],
        &local,
        &roaming,
    );
    assert_eq!(missing_consent.status.code(), Some(3));
    let stderr: serde_json::Value = serde_json::from_slice(&missing_consent.stderr).unwrap();
    assert_eq!(stderr["error"]["class"].as_str(), Some("approval_required"));

    let database = temp.path().join("history.db");
    let same_profile_batch = cli_output_with_browser_roots(
        &[
            "/be".into(),
            "Tab Mix;BuiltWith".into(),
            "/firefox".into(),
            "--execute".into(),
            "--approve".into(),
            "--database".into(),
            database.display().to_string(),
        ],
        &local,
        &roaming,
    );
    assert!(
        same_profile_batch.status.success(),
        "same-profile batch failed: stdout={} stderr={}",
        String::from_utf8_lossy(&same_profile_batch.stdout),
        String::from_utf8_lossy(&same_profile_batch.stderr)
    );
    let stdout: serde_json::Value = serde_json::from_slice(&same_profile_batch.stdout).unwrap();
    assert_eq!(stdout["extension_count"].as_u64(), Some(2));
    assert_eq!(stdout["execution"]["completed_items"].as_u64(), Some(1));
    assert_eq!(stdout["execution"]["failed_items"].as_u64(), Some(0));
    let details = stdout["removal_results"]["details"].as_array().unwrap();
    assert_eq!(details.len(), 1, "{stdout}");
    assert_eq!(
        details[0]["extension_ids"],
        serde_json::json!(["tabmix@example.invalid", "builtwith@example.invalid"])
    );
    assert_eq!(
        details[0]["metadata_removed_verified"].as_bool(),
        Some(true)
    );
    assert_eq!(details[0]["completion"].as_str(), Some("verified"));

    let selected_profile = roaming
        .join("Mozilla")
        .join("Firefox")
        .join("Profiles")
        .join("abc.default-release");
    let after_text = std::fs::read_to_string(selected_profile.join("extensions.json")).unwrap();
    let after: serde_json::Value = serde_json::from_str(&after_text).unwrap();
    let remaining = after["addons"]
        .as_array()
        .unwrap()
        .iter()
        .filter_map(|addon| addon["id"].as_str())
        .collect::<Vec<_>>();
    assert_eq!(remaining, vec!["control@example.invalid"], "{after_text}");
    let other_profile = roaming
        .join("Mozilla")
        .join("Firefox")
        .join("Profiles")
        .join("xyz.custom")
        .join("extensions.json");
    assert!(
        std::fs::read_to_string(other_profile)
            .unwrap()
            .contains("other-tabmix@example.invalid"),
        "other profile lost its unrelated extension"
    );
    assert!(
        database.exists(),
        "approved batch created no history database"
    );

    let malformed =
        cli_output_with_browser_roots(&["/be".into(), "Tab Mix".into()], &local, &roaming);
    assert_eq!(malformed.status.code(), Some(2));
    let stderr: serde_json::Value = serde_json::from_slice(&malformed.stderr).unwrap();
    assert_eq!(stderr["error"]["class"].as_str(), Some("syntax_error"));
}

#[test]
fn browser_extension_batch_removal_fails_closed_when_simulated_firefox_is_running() {
    let temp = tempfile::tempdir().unwrap();
    let local = temp.path().join("local");
    let roaming = temp.path().join("roaming");
    write_firefox_profile(
        &roaming,
        "abc.default-release",
        &[
            ("tabmix@example.invalid", "Tab Mix"),
            ("builtwith@example.invalid", "BuiltWith"),
            ("control@example.invalid", "Control"),
        ],
    );
    let selected_profile = roaming
        .join("Mozilla")
        .join("Firefox")
        .join("Profiles")
        .join("abc.default-release");
    let extensions_json = selected_profile.join("extensions.json");
    let extensions_json_before = std::fs::read_to_string(&extensions_json).unwrap();
    let payload_dir = selected_profile.join("extensions");
    std::fs::create_dir_all(&payload_dir).unwrap();
    let tabmix_payload = payload_dir.join("tabmix@example.invalid.xpi");
    let builtwith_payload = payload_dir.join("builtwith@example.invalid.xpi");
    let control_payload = payload_dir.join("control@example.invalid.xpi");
    std::fs::write(&tabmix_payload, b"tabmix payload").unwrap();
    std::fs::write(&builtwith_payload, b"builtwith payload").unwrap();
    std::fs::write(&control_payload, b"control payload").unwrap();

    let database = temp.path().join("history.db");
    let output = cli_output_with_browser_roots_and_processes(
        &[
            "/be".into(),
            "Tab Mix;BuiltWith".into(),
            "/firefox".into(),
            "--execute".into(),
            "--approve".into(),
            "--database".into(),
            database.display().to_string(),
        ],
        &local,
        &roaming,
        "424242:firefox.exe;424243:firefox.exe",
    );
    assert_eq!(
        output.status.code(),
        Some(5),
        "running-browser removal did not fail closed: stdout={} stderr={}",
        String::from_utf8_lossy(&output.stdout),
        String::from_utf8_lossy(&output.stderr)
    );
    let stderr: serde_json::Value = serde_json::from_slice(&output.stderr).unwrap();
    assert_eq!(stderr["error"]["class"].as_str(), Some("blocked_by_state"));
    assert_eq!(stderr["error"]["exit_code"].as_u64(), Some(5));
    assert!(
        stderr["error"]["message"].as_str().is_some_and(|message| {
            message
                .contains("firefox is running in 2 process(es); close it before extension removal")
        }),
        "unexpected running-browser error: {stderr}"
    );

    assert_eq!(
        std::fs::read_to_string(&extensions_json).unwrap(),
        extensions_json_before,
        "blocked removal changed extensions.json"
    );
    assert_eq!(std::fs::read(&tabmix_payload).unwrap(), b"tabmix payload");
    assert_eq!(
        std::fs::read(&builtwith_payload).unwrap(),
        b"builtwith payload"
    );
    assert_eq!(std::fs::read(&control_payload).unwrap(), b"control payload");
    assert!(
        !database.exists(),
        "blocked removal created a history database"
    );
}

#[test]
fn browser_extension_exact_names_reject_ambiguity_within_scope() {
    let temp = tempfile::tempdir().unwrap();
    let local = temp.path().join("local");
    let roaming = temp.path().join("roaming");
    write_firefox_profile(
        &roaming,
        "abc.default-release",
        &[
            ("one@example.invalid", "Duplicate"),
            ("two@example.invalid", "Duplicate"),
        ],
    );
    let output = cli_output_with_browser_roots(
        &[
            "browser".into(),
            "extension-plan".into(),
            "--extension-name".into(),
            "Duplicate".into(),
            "--browser".into(),
            "firefox".into(),
            "--default-profile".into(),
        ],
        &local,
        &roaming,
    );
    assert_eq!(output.status.code(), Some(4));
    let stderr: serde_json::Value = serde_json::from_slice(&output.stderr).unwrap();
    assert_eq!(stderr["error"]["class"].as_str(), Some("target_invalid"));
    assert!(
        stderr["error"]["message"]
            .as_str()
            .is_some_and(|message| message.contains("exactly one extension")),
        "unexpected ambiguity error: {stderr}"
    );
}
