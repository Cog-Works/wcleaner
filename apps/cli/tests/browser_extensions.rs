#![cfg(windows)]

use std::path::Path;
use std::process::Command;

fn cli_output_with_browser_roots(
    args: &[String],
    local_app_data: &Path,
    roaming_app_data: &Path,
) -> std::process::Output {
    Command::new(env!("CARGO_BIN_EXE_wcleaner-cli"))
        .args(args)
        .env("LOCALAPPDATA", local_app_data)
        .env("APPDATA", roaming_app_data)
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
    assert_eq!(same_profile_batch.status.code(), Some(4));
    let stderr: serde_json::Value = serde_json::from_slice(&same_profile_batch.stderr).unwrap();
    assert_eq!(stderr["error"]["class"].as_str(), Some("target_invalid"));
    assert!(
        stderr["error"]["message"]
            .as_str()
            .is_some_and(|message| message.contains("multiple extensions in one Firefox profile")),
        "unexpected same-profile batch error: {stderr}"
    );
    assert!(
        !database.exists(),
        "refused same-profile batch created a history database"
    );

    let malformed =
        cli_output_with_browser_roots(&["/be".into(), "Tab Mix".into()], &local, &roaming);
    assert_eq!(malformed.status.code(), Some(2));
    let stderr: serde_json::Value = serde_json::from_slice(&malformed.stderr).unwrap();
    assert_eq!(stderr["error"]["class"].as_str(), Some("syntax_error"));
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
