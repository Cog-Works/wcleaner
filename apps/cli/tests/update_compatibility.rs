#![cfg(windows)]

use std::process::Command;

fn test_home() -> std::path::PathBuf {
    std::env::temp_dir().join(format!(
        "wc-update-compat-{}-{}",
        std::process::id(),
        std::time::SystemTime::now()
            .duration_since(std::time::UNIX_EPOCH)
            .unwrap()
            .as_nanos()
    ))
}

fn cli_output_in_home(args: &[&str], local_app_data: &std::path::Path) -> std::process::Output {
    std::fs::create_dir_all(local_app_data).unwrap();
    Command::new(env!("CARGO_BIN_EXE_wcleaner-cli"))
        .args(args)
        .env("LOCALAPPDATA", local_app_data)
        .output()
        .unwrap()
}

fn cli_output(args: &[&str]) -> std::process::Output {
    let local_app_data = test_home();
    let output = cli_output_in_home(args, &local_app_data);
    let _ = std::fs::remove_dir_all(&local_app_data);
    output
}

fn stderr_json(output: &std::process::Output) -> serde_json::Value {
    serde_json::from_slice(&output.stderr).unwrap()
}

#[test]
fn update_transport_failure_does_not_break_offline_inventory_use() {
    let update = cli_output(&[
        "update",
        "check",
        "--manifest",
        "https://127.0.0.1:1/manifest.json",
        "--signer-thumbprint",
        "aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa",
    ]);
    assert_eq!(update.status.code(), Some(1));
    assert!(
        update.stdout.is_empty(),
        "failed update check emitted partial stdout"
    );
    let error = stderr_json(&update);
    assert_eq!(
        error["error"]["class"].as_str(),
        Some("operational_failure")
    );
    assert!(
        error["error"]["message"]
            .as_str()
            .is_some_and(|message| message.contains("update manifest fetch failed")),
        "unexpected update error: {error}"
    );

    let inventory = cli_output(&["inventory", "list", "--limit", "1"]);
    assert_eq!(
        inventory.status.code(),
        Some(0),
        "offline inventory use failed after update transport failure: {}",
        String::from_utf8_lossy(&inventory.stderr)
    );
    assert!(
        !inventory.stdout.is_empty(),
        "offline inventory use returned no output"
    );
}

#[test]
fn revo_update_silent_transport_failure_does_not_break_offline_inventory_use() {
    let local_app_data = test_home();
    let settings_dir = local_app_data.join("WCleaner");
    std::fs::create_dir_all(&settings_dir).unwrap();
    let settings = serde_json::json!({
        "schema_version": 1,
        "update_manifest_url": "https://127.0.0.1:1/manifest.json",
        "update_signer_thumbprint": "a".repeat(40),
        "update_verifying_key": "b".repeat(64),
        "update_key_id": "transport-test",
    });
    std::fs::write(
        settings_dir.join("settings.json"),
        serde_json::to_vec_pretty(&settings).unwrap(),
    )
    .unwrap();

    let update = cli_output_in_home(&["/update", "/silent"], &local_app_data);
    assert_eq!(update.status.code(), Some(1));
    assert!(
        update.stdout.is_empty(),
        "failed silent update emitted partial stdout"
    );
    let error = stderr_json(&update);
    assert_eq!(
        error["error"]["class"].as_str(),
        Some("operational_failure")
    );
    assert!(
        error["error"]["message"]
            .as_str()
            .is_some_and(|message| message.contains("update manifest fetch failed")),
        "unexpected silent update error: {error}"
    );

    let inventory = cli_output_in_home(&["inventory", "list", "--limit", "1"], &local_app_data);
    assert_eq!(
        inventory.status.code(),
        Some(0),
        "offline inventory use failed after silent update transport failure: {}",
        String::from_utf8_lossy(&inventory.stderr)
    );
    assert!(
        !inventory.stdout.is_empty(),
        "offline inventory use returned no output"
    );
    let _ = std::fs::remove_dir_all(&local_app_data);
}

#[test]
fn revo_update_silent_fails_closed_without_signed_update_settings() {
    let output = cli_output(&["/update", "/silent"]);
    assert_eq!(output.status.code(), Some(5));
    assert!(
        output.stdout.is_empty(),
        "fail-closed update emitted partial stdout"
    );
    let error = stderr_json(&output);
    assert_eq!(error["error"]["class"].as_str(), Some("blocked_by_state"));
    assert!(
        error["error"]["message"]
            .as_str()
            .is_some_and(|message| message.contains("silent update requires update_manifest_url")),
        "unexpected update error: {error}"
    );

    for args in [
        vec!["/update"],
        vec!["/update", "/silent", "unexpected"],
        vec!["/update", "/interactive"],
    ] {
        let output = cli_output(&args);
        assert_eq!(output.status.code(), Some(2), "args {args:?}");
        let error = stderr_json(&output);
        assert_eq!(error["error"]["class"].as_str(), Some("syntax_error"));
    }
}
