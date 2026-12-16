#![cfg(windows)]

//! End-to-end shell-integration coverage. The default tests exercise only
//! read-only/approval-gated CLI behavior. The round-trip test is explicitly
//! ignored because it writes real per-user Explorer verbs; it is intended for
//! a resettable Windows validation VM and creates only synthetic sentinel
//! handlers alongside the WCleaner verbs.

use std::process::{Command, Output};

fn cli_output(args: &[&str]) -> Output {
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
    serde_json::from_slice(&output.stdout).unwrap_or_else(|error| {
        panic!(
            "CLI stdout was not JSON: {error}; stdout={}",
            String::from_utf8_lossy(&output.stdout)
        )
    })
}

#[test]
fn shell_integration_status_is_read_only_and_reports_all_verbs() {
    let json = cli_json(&["shell-integration", "status"]);
    assert_eq!(json["read_only"].as_bool(), Some(true));
    let verbs = json["verbs"].as_array().unwrap();
    assert_eq!(verbs.len(), 3);
    let key_paths = verbs
        .iter()
        .map(|verb| verb["verb_key_path"].as_str().unwrap().to_string())
        .collect::<Vec<_>>();
    assert!(key_paths.contains(&r"HKCU\Software\Classes\*\shell\WCleaner.ForcedScan".to_string()));
    assert!(
        key_paths
            .contains(&r"HKCU\Software\Classes\Directory\shell\WCleaner.ForcedScan".to_string())
    );
    assert!(
        key_paths.contains(
            &r"HKCU\Software\Classes\exefile\shell\WCleaner.MonitorInstaller".to_string()
        )
    );
}

#[test]
fn shell_integration_register_and_unregister_require_explicit_approval() {
    for verb in ["register", "unregister"] {
        let output = cli_output(&["shell-integration", verb]);
        assert_eq!(output.status.code(), Some(3), "{verb}: {output:?}");
        assert!(
            output.stdout.is_empty(),
            "{verb} without approval must not emit a mutation report"
        );
        let stderr: serde_json::Value = serde_json::from_slice(&output.stderr).unwrap();
        assert!(
            stderr["error"]["message"]
                .as_str()
                .is_some_and(|message| message.contains("requires --approve")),
            "unexpected approval error for {verb}: {stderr}"
        );
    }
}

fn registry_string_bytes(value: &str) -> Vec<u8> {
    value
        .encode_utf16()
        .chain(std::iter::once(0))
        .flat_map(|unit| unit.to_le_bytes())
        .collect()
}

fn hkcu_relative(key_path: &str) -> String {
    let normalized = key_path.replace('/', "\\");
    assert!(
        normalized
            .get(..5)
            .is_some_and(|prefix| prefix.eq_ignore_ascii_case(r"hkcu\")),
        "test registry keys must stay under HKCU: {key_path}"
    );
    normalized[5..].to_string()
}

fn create_hkcu_key(key_path: &str) -> windows_registry::Key {
    let relative = hkcu_relative(key_path);
    let mut current = String::new();
    for component in relative.split('\\') {
        if !current.is_empty() {
            current.push('\\');
        }
        current.push_str(component);
        let mut options = windows_registry::CURRENT_USER.options();
        options.read().write().create().wow64_64();
        options
            .open(&current)
            .unwrap_or_else(|error| panic!("failed to create fixture key {current}: {error}"));
    }
    let mut options = windows_registry::CURRENT_USER.options();
    options.read().write().wow64_64();
    options
        .open(&relative)
        .unwrap_or_else(|error| panic!("failed to open fixture key {key_path}: {error}"))
}

fn write_string_value(key_path: &str, value_name: &str, value: &str) {
    let key = create_hkcu_key(key_path);
    key.set_bytes(
        value_name,
        windows_registry::Type::String,
        &registry_string_bytes(value),
    )
    .unwrap_or_else(|error| panic!("failed to write {key_path}::{value_name}: {error}"));
}

fn read_string_value(key_path: &str, value_name: &str) -> Option<String> {
    let relative = hkcu_relative(key_path);
    let mut options = windows_registry::CURRENT_USER.options();
    options.read().wow64_64();
    let key = options.open(&relative).ok()?;
    key.get_string(value_name).ok()
}

fn registry_key_exists(key_path: &str) -> bool {
    wcleaner_windows::registry_key_exists(&wcleaner_core::RegistryView::X64, key_path)
        .unwrap_or(false)
}

fn delete_key_if_present(key_path: &str) {
    let _ = wcleaner_windows::delete_registry_key(&wcleaner_core::RegistryView::X64, key_path);
}

fn shell_verb_key(target_class: &str, verb: &str) -> String {
    format!(r"HKCU\Software\Classes\{target_class}\shell\{verb}")
}

struct ShellIntegrationFixture {
    foreign_verbs: Vec<String>,
    nested_foreign_key: String,
    sentinel_value: String,
}

impl ShellIntegrationFixture {
    fn new() -> Self {
        let nanos = std::time::SystemTime::now()
            .duration_since(std::time::UNIX_EPOCH)
            .unwrap()
            .as_nanos();
        let verb = format!("WCleanerForeignSentinel.{}.{nanos}", std::process::id());
        let foreign_verbs = ["*", "Directory", "exefile"]
            .iter()
            .map(|target_class| shell_verb_key(target_class, &verb))
            .collect::<Vec<_>>();
        let nested_foreign_key = format!(
            r"{}\ForeignNestedSentinel.{nanos}",
            shell_verb_key("*", wcleaner_windows::SHELL_INTEGRATION_VERB)
        );
        let sentinel_value = format!("foreign sentinel {nanos}");
        Self {
            foreign_verbs,
            nested_foreign_key,
            sentinel_value,
        }
    }

    fn create_foreign_handlers(&self) {
        for key_path in &self.foreign_verbs {
            write_string_value(key_path, "MUIVerb", &self.sentinel_value);
            write_string_value(
                &format!(r"{key_path}\command"),
                "",
                r"C:\Windows\notepad.exe",
            );
        }
    }

    fn assert_foreign_handlers_unchanged(&self) {
        for key_path in &self.foreign_verbs {
            assert_eq!(
                read_string_value(key_path, "MUIVerb").as_deref(),
                Some(self.sentinel_value.as_str()),
                "foreign handler value changed at {key_path}"
            );
            assert_eq!(
                read_string_value(&format!(r"{key_path}\command"), "").as_deref(),
                Some(r"C:\Windows\notepad.exe"),
                "foreign handler command changed at {key_path}"
            );
        }
    }

    fn plant_nested_foreign_content(&self) {
        write_string_value(&self.nested_foreign_key, "MUIVerb", &self.sentinel_value);
    }

    fn remove_nested_foreign_content(&self) {
        delete_key_if_present(&self.nested_foreign_key);
    }
}

impl Drop for ShellIntegrationFixture {
    fn drop(&mut self) {
        self.remove_nested_foreign_content();
        let _ = cli_output(&["shell-integration", "unregister", "--approve"]);
        for key_path in self.foreign_verbs.iter().rev() {
            delete_key_if_present(key_path);
        }
    }
}

#[test]
#[ignore = "writes real per-user Explorer verbs; run only on a resettable Windows VM"]
fn shell_integration_round_trip_preserves_foreign_handlers() {
    let before = cli_json(&["shell-integration", "status"]);
    assert!(
        before["verbs"]
            .as_array()
            .unwrap()
            .iter()
            .all(|verb| !verb["present"].as_bool().unwrap()),
        "inconclusive: WCleaner shell verbs already exist on this machine: {before}"
    );

    let fixture = ShellIntegrationFixture::new();
    fixture.create_foreign_handlers();
    fixture.assert_foreign_handlers_unchanged();

    for action in ["register", "unregister"] {
        let denied = cli_output(&["shell-integration", action]);
        assert_eq!(
            denied.status.code(),
            Some(3),
            "{action} without approval did not exit 3"
        );
        assert!(
            denied.stdout.is_empty(),
            "{action} without approval emitted a mutation report"
        );
    }

    let register = cli_output(&["shell-integration", "register", "--approve"]);
    assert!(
        register.status.success(),
        "registration failed: {}",
        String::from_utf8_lossy(&register.stderr)
    );
    fixture.assert_foreign_handlers_unchanged();

    let register_json: serde_json::Value = serde_json::from_slice(&register.stdout).unwrap();
    let executable = register_json["executable"].as_str().unwrap();
    let forced_command = register_json["verbs"]
        .as_array()
        .unwrap()
        .iter()
        .find(|verb| {
            verb["verb_key_path"].as_str()
                == Some(r"HKCU\Software\Classes\*\shell\WCleaner.ForcedScan")
        })
        .and_then(|verb| verb["command"].as_str())
        .unwrap();
    assert_eq!(
        forced_command,
        format!("\"{executable}\" uninstall forced-scan --path \"%1\"")
    );

    let scan_fixture = tempfile::tempdir().unwrap();
    let remnant = scan_fixture.path().join("remnant.txt");
    std::fs::write(&remnant, "synthetic remnant").unwrap();
    let scan_path = scan_fixture.path().to_string_lossy().to_string();
    let scan = cli_output(&["uninstall", "forced-scan", "--path", &scan_path]);
    assert!(
        scan.status.success(),
        "registered forced-scan command shape failed: {}",
        String::from_utf8_lossy(&scan.stderr)
    );
    let scan_json: serde_json::Value = serde_json::from_slice(&scan.stdout).unwrap();
    assert_eq!(scan_json["scan_only"].as_bool(), Some(true));
    assert_eq!(scan_json["mutation_enabled"].as_bool(), Some(false));
    assert_eq!(scan_json["target_kind"].as_str(), Some("exact-path"));
    assert!(
        remnant.is_file(),
        "read-only forced scan mutated the synthetic fixture"
    );

    fixture.plant_nested_foreign_content();
    let refused = cli_output(&["shell-integration", "unregister", "--approve"]);
    assert!(
        !refused.status.success(),
        "unregister unexpectedly removed a verb key containing foreign nested data"
    );
    let refusal_stderr = String::from_utf8_lossy(&refused.stderr);
    assert!(
        refusal_stderr.contains("foreign shell data"),
        "unexpected refusal detail: {refusal_stderr}"
    );
    assert!(
        registry_key_exists(&fixture.nested_foreign_key),
        "foreign nested shell data was deleted despite the refusal"
    );

    fixture.remove_nested_foreign_content();
    let unregister = cli_output(&["shell-integration", "unregister", "--approve"]);
    assert!(
        unregister.status.success(),
        "unregistration failed after nested fixture cleanup: {}",
        String::from_utf8_lossy(&unregister.stderr)
    );
    let after = cli_json(&["shell-integration", "status"]);
    assert!(
        after["verbs"]
            .as_array()
            .unwrap()
            .iter()
            .all(|verb| !verb["present"].as_bool().unwrap()),
        "WCleaner shell verbs remained after unregister: {after}"
    );
    fixture.assert_foreign_handlers_unchanged();
}
