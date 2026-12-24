#![cfg(windows)]

use std::process::Command;

fn test_home() -> std::path::PathBuf {
    // Parallel tests can read the same clock value, so the timestamp alone can
    // hand two tests one directory and mix their settings.
    static NEXT: std::sync::atomic::AtomicU64 = std::sync::atomic::AtomicU64::new(0);
    std::env::temp_dir().join(format!(
        "wc-update-compat-{}-{}-{}",
        std::process::id(),
        NEXT.fetch_add(1, std::sync::atomic::Ordering::Relaxed),
        std::time::SystemTime::now()
            .duration_since(std::time::UNIX_EPOCH)
            .unwrap()
            .as_nanos()
    ))
}

fn cli_output_in_home(args: &[&str], local_app_data: &std::path::Path) -> std::process::Output {
    std::fs::create_dir_all(local_app_data).unwrap();
    let program_data = local_app_data.join("isolated-programdata");
    std::fs::create_dir_all(&program_data).unwrap();
    Command::new(env!("CARGO_BIN_EXE_wcleaner-cli"))
        .args(args)
        .env("LOCALAPPDATA", local_app_data)
        // Update recovery/apply state is machine-scoped in production. Keep
        // even a future negative-path regression inside the disposable test
        // root rather than ever letting the host ProgramData namespace
        // participate in a hermetic test.
        .env("PROGRAMDATA", program_data)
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

fn test_architecture_token() -> &'static str {
    match std::env::consts::ARCH {
        "x86_64" => "x64",
        "aarch64" => "arm64",
        other => other,
    }
}

fn write_signed_manifest(local_app_data: &std::path::Path) -> (std::path::PathBuf, String) {
    let seed = wcleaner_windows::random_bytes(32)
        .unwrap()
        .iter()
        .map(|byte| format!("{byte:02x}"))
        .collect::<String>();
    let verifying_key = wcleaner_core::update::update_verifying_key_hex(&seed).unwrap();
    let manifest = serde_json::json!({
        "schema_version": 1,
        "product": "wcleaner",
        "channel": "stable",
        "packages": [{
            "version": "99.0.0",
            "architecture": test_architecture_token(),
            "url": "https://updates.example.invalid/wcleaner-99.0.0.msi",
            "size_bytes": 1234,
            "sha256": "0".repeat(64),
            "signer_thumbprint": "a".repeat(40),
            "minimum_os_build": 0,
            "release_notes_url": serde_json::Value::Null,
        }]
    });
    let manifest_json = serde_json::to_string_pretty(&manifest).unwrap();
    let signed =
        wcleaner_core::update::sign_update_manifest(&manifest_json, "e2e-update", &seed).unwrap();
    let path = local_app_data.join("signed-update-manifest.json");
    std::fs::write(&path, serde_json::to_vec_pretty(&signed).unwrap()).unwrap();
    (path, verifying_key)
}

#[test]
fn signed_manual_update_check_writes_non_authoritative_desktop_notice_cache() {
    let local_app_data = test_home();
    std::fs::create_dir_all(&local_app_data).unwrap();
    let (manifest_path, verifying_key) = write_signed_manifest(&local_app_data);
    let output = cli_output_in_home(
        &[
            "update",
            "check",
            "--manifest",
            &manifest_path.display().to_string(),
            "--signer-thumbprint",
            &"a".repeat(40),
            "--update-key-id",
            "e2e-update",
            "--update-verifying-key",
            &verifying_key,
        ],
        &local_app_data,
    );
    assert_eq!(
        output.status.code(),
        Some(0),
        "signed update check failed: {}",
        String::from_utf8_lossy(&output.stderr)
    );
    let payload: serde_json::Value = serde_json::from_slice(&output.stdout).unwrap();
    assert_eq!(payload["outcome"].as_str(), Some("update_available"));
    assert_eq!(payload["version"].as_str(), Some("99.0.0"));
    assert_eq!(payload["update_notice_cache_written"].as_bool(), Some(true));

    let cache_path = local_app_data
        .join("WCleaner")
        .join(wcleaner_core::update::UPDATE_CHECK_CACHE_FILE_NAME);
    let cache_text = std::fs::read_to_string(cache_path).unwrap();
    assert!(
        !cache_text.contains(&verifying_key),
        "informational cache must store a key fingerprint, not the pinned key material"
    );
    let cache: wcleaner_core::update::UpdateCheckCache = serde_json::from_str(&cache_text).unwrap();
    cache.validate().unwrap();
    assert_eq!(
        cache.outcome,
        wcleaner_core::update::UpdateCheckCacheOutcome::UpdateAvailable
    );
    assert_eq!(cache.current_version, env!("CARGO_PKG_VERSION"));
    assert_eq!(cache.version.as_deref(), Some("99.0.0"));
    assert!(cache.matches_pins(
        &manifest_path.display().to_string(),
        &"a".repeat(40),
        "e2e-update",
        &verifying_key,
    ));
    assert!(!cache.matches_pins(
        "https://updates.example.invalid/other-manifest.json",
        &"a".repeat(40),
        "e2e-update",
        &verifying_key,
    ));
    assert!(!cache.matches_pins(
        &manifest_path.display().to_string(),
        &"a".repeat(40),
        "e2e-update",
        &"c".repeat(64),
    ));

    let repeat = cli_output_in_home(
        &[
            "update",
            "check",
            "--manifest",
            &manifest_path.display().to_string(),
            "--signer-thumbprint",
            &"a".repeat(40),
            "--update-key-id",
            "e2e-update",
            "--update-verifying-key",
            &verifying_key,
        ],
        &local_app_data,
    );
    assert_eq!(
        repeat.status.code(),
        Some(0),
        "repeated signed update check over an existing cache failed: {}",
        String::from_utf8_lossy(&repeat.stderr)
    );

    let cache_before_failure = std::fs::read(
        local_app_data
            .join("WCleaner")
            .join(wcleaner_core::update::UPDATE_CHECK_CACHE_FILE_NAME),
    )
    .unwrap();
    let failed = cli_output_in_home(
        &[
            "update",
            "check",
            "--manifest",
            "https://127.0.0.1:1/manifest.json",
            "--signer-thumbprint",
            &"a".repeat(40),
        ],
        &local_app_data,
    );
    assert_eq!(failed.status.code(), Some(1));
    assert!(
        failed.stdout.is_empty(),
        "failed update check emitted partial stdout"
    );
    let cache_after_failure = std::fs::read(
        local_app_data
            .join("WCleaner")
            .join(wcleaner_core::update::UPDATE_CHECK_CACHE_FILE_NAME),
    )
    .unwrap();
    assert_eq!(
        cache_before_failure, cache_after_failure,
        "transport failure rewrote or destroyed the prior informational update cache"
    );
    let _ = std::fs::remove_dir_all(&local_app_data);
}

#[test]
fn schedule_enable_fails_closed_before_task_registration_without_signed_key_pins() {
    let local_app_data = test_home();
    let output = cli_output_in_home(
        &[
            "update",
            "schedule",
            "enable",
            "--manifest",
            "https://updates.example.invalid/manifest.json",
            "--signer-thumbprint",
            &"a".repeat(40),
        ],
        &local_app_data,
    );
    assert_eq!(output.status.code(), Some(4));
    assert!(
        output.stdout.is_empty(),
        "failed schedule enable emitted partial stdout"
    );
    let error = stderr_json(&output);
    assert_eq!(error["error"]["class"].as_str(), Some("target_invalid"));
    assert!(
        error["error"]["message"]
            .as_str()
            .is_some_and(|message| message.contains("--update-key-id")),
        "unexpected schedule error: {error}"
    );
    assert!(
        !local_app_data
            .join("WCleaner")
            .join("settings.json")
            .exists(),
        "incomplete signed-update settings were persisted before task registration"
    );
    let _ = std::fs::remove_dir_all(&local_app_data);
}

#[test]
fn scheduled_update_check_is_disabled_by_default_and_writes_no_notice_cache() {
    let local_app_data = test_home();
    let output = cli_output_in_home(&["update", "run-scheduled"], &local_app_data);
    assert_eq!(
        output.status.code(),
        Some(0),
        "disabled scheduled check failed: {}",
        String::from_utf8_lossy(&output.stderr)
    );
    let payload: serde_json::Value = serde_json::from_slice(&output.stdout).unwrap();
    assert_eq!(payload["outcome"].as_str(), Some("skipped"));
    assert_eq!(
        payload["reason"].as_str(),
        Some("update checks disabled in settings")
    );
    assert!(
        !local_app_data
            .join("WCleaner")
            .join(wcleaner_core::update::UPDATE_CHECK_CACHE_FILE_NAME)
            .exists(),
        "disabled scheduled check wrote an update notice cache"
    );
    let _ = std::fs::remove_dir_all(&local_app_data);
}

#[test]
fn scheduled_update_transport_failure_preserves_desktop_notice_cache() {
    let local_app_data = test_home();
    let settings_dir = local_app_data.join("WCleaner");
    std::fs::create_dir_all(&settings_dir).unwrap();
    let manifest_url = "https://127.0.0.1:1/manifest.json";
    let signer = "a".repeat(40);
    let verifying_key = "b".repeat(64);
    let key_id = "scheduled-cache-test";
    let settings = serde_json::json!({
        "schema_version": 1,
        "update_checks_enabled": true,
        "update_manifest_url": manifest_url,
        "update_signer_thumbprint": signer,
        "update_verifying_key": verifying_key,
        "update_key_id": key_id,
    });
    std::fs::write(
        settings_dir.join("settings.json"),
        serde_json::to_vec_pretty(&settings).unwrap(),
    )
    .unwrap();

    let prior_cache = wcleaner_core::update::UpdateCheckCache {
        schema_version: wcleaner_core::update::UPDATE_CHECK_CACHE_SCHEMA_VERSION,
        outcome: wcleaner_core::update::UpdateCheckCacheOutcome::UpdateAvailable,
        current_version: env!("CARGO_PKG_VERSION").to_string(),
        version: Some("99.0.0".to_string()),
        size_bytes: Some(1234),
        release_notes_url: None,
        manifest_fingerprint: wcleaner_core::update::update_source_fingerprint(manifest_url),
        signer_thumbprint: signer.clone(),
        update_key_id: key_id.to_string(),
        verifying_key_fingerprint: wcleaner_core::update::update_pin_fingerprint(&verifying_key),
        checked_epoch_seconds: std::time::SystemTime::now()
            .duration_since(std::time::UNIX_EPOCH)
            .unwrap()
            .as_secs(),
    };
    prior_cache.validate().unwrap();
    let cache_path = settings_dir.join(wcleaner_core::update::UPDATE_CHECK_CACHE_FILE_NAME);
    std::fs::write(
        &cache_path,
        serde_json::to_vec_pretty(&prior_cache).unwrap(),
    )
    .unwrap();
    let before = std::fs::read(&cache_path).unwrap();

    let output = cli_output_in_home(&["update", "run-scheduled"], &local_app_data);
    assert_eq!(output.status.code(), Some(1));
    assert!(
        output.stdout.is_empty(),
        "failed scheduled update check emitted partial stdout"
    );
    let error = stderr_json(&output);
    assert_eq!(
        error["error"]["class"].as_str(),
        Some("operational_failure")
    );
    assert!(
        error["error"]["message"]
            .as_str()
            .is_some_and(|message| message.contains("update manifest fetch failed")),
        "unexpected scheduled update error: {error}"
    );
    assert_eq!(
        before,
        std::fs::read(&cache_path).unwrap(),
        "failed scheduled update check rewrote or destroyed the prior desktop notice cache"
    );
    let _ = std::fs::remove_dir_all(&local_app_data);
}
