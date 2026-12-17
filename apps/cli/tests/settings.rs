//! End-to-end settings import/export validation through the real CLI binary.
//! Every invocation is isolated in a temporary LOCALAPPDATA tree.
#![cfg(windows)]

use serde_json::{Value, json};
use std::{fs, path::Path, process::Command};

fn cli(root: &Path) -> Command {
    let mut command = Command::new(env!("CARGO_BIN_EXE_wcleaner-cli"));
    command.current_dir(root).env("LOCALAPPDATA", root);
    command
}

fn settings_file(root: &Path) -> std::path::PathBuf {
    root.join("WCleaner").join("settings.json")
}

fn write_import(root: &Path, document: &Value) -> std::path::PathBuf {
    let path = root.join("import-settings.json");
    fs::write(&path, serde_json::to_vec_pretty(document).unwrap()).unwrap();
    path
}

fn valid_document() -> Value {
    json!({
        "schema_version": 1,
        "theme": "system",
        "accent_color": "teal",
        "font_scale": 1.25,
        "font_family": "consolas",
        "language": "de-AT",
        "start_module": "trace-logs",
        "picker_compact": true,
        "minimize_to_tray": true,
        "hidden_modules": ["hunter", "windows-apps"]
    })
}

fn import_document(root: &Path, document: &Value) -> std::process::Output {
    let path = write_import(root, document);
    cli(root)
        .args(["settings", "import"])
        .arg(&path)
        .output()
        .unwrap()
}

fn show_settings(root: &Path) -> Value {
    let output = cli(root).args(["settings", "show"]).output().unwrap();
    assert!(
        output.status.success(),
        "settings show failed: {}",
        String::from_utf8_lossy(&output.stderr)
    );
    serde_json::from_slice(&output.stdout).unwrap()
}

#[test]
fn settings_import_show_and_export_round_trip_through_real_cli() {
    let temp = tempfile::tempdir().unwrap();
    let root = temp.path();
    let document = valid_document();

    let imported = import_document(root, &document);
    assert!(
        imported.status.success(),
        "valid import failed: {}",
        String::from_utf8_lossy(&imported.stderr)
    );
    assert!(settings_file(root).is_file());

    let shown = show_settings(root);
    assert_eq!(shown["schema_version"], 1);
    assert_eq!(shown["theme"], "system");
    assert_eq!(shown["accent_color"], "teal");
    assert_eq!(shown["font_scale"], 1.25);
    assert_eq!(shown["font_family"], "consolas");
    assert_eq!(shown["language"], "de-AT");
    assert_eq!(shown["start_module"], "trace-logs");
    assert_eq!(shown["picker_compact"], true);
    assert_eq!(shown["minimize_to_tray"], true);
    assert_eq!(shown["hidden_modules"], json!(["hunter", "windows-apps"]));

    let export_path = root.join("exported-settings.json");
    let exported = cli(root)
        .args(["settings", "export"])
        .arg(&export_path)
        .output()
        .unwrap();
    assert!(
        exported.status.success(),
        "settings export failed: {}",
        String::from_utf8_lossy(&exported.stderr)
    );
    let exported_document: Value =
        serde_json::from_slice(&fs::read(&export_path).unwrap()).unwrap();
    assert_eq!(exported_document, shown);
    assert!(
        exported_document.get("approval_fingerprint").is_none()
            && exported_document.get("cleanup_scope").is_none()
            && exported_document.get("operation_consent").is_none(),
        "exported settings contain consent-shaped state: {exported_document}"
    );
}

#[test]
fn schema_one_settings_without_new_appearance_fields_keep_defaults() {
    let temp = tempfile::tempdir().unwrap();
    let root = temp.path();
    let mut legacy = valid_document();
    for field in ["font_family", "accent_color"] {
        assert!(legacy.as_object_mut().unwrap().remove(field).is_some());
    }

    let imported = import_document(root, &legacy);
    assert!(
        imported.status.success(),
        "schema-one document without additive appearance fields failed: {}",
        String::from_utf8_lossy(&imported.stderr)
    );
    let shown = show_settings(root);
    assert_eq!(shown["font_family"], "system");
    assert!(
        shown.get("accent_color").is_none(),
        "orange is the omitted default"
    );
}

#[test]
fn invalid_settings_imports_fail_closed_and_leave_existing_bytes_untouched() {
    let temp = tempfile::tempdir().unwrap();
    let root = temp.path();
    let baseline = valid_document();
    let imported = import_document(root, &baseline);
    assert!(imported.status.success());
    let baseline_bytes = fs::read(settings_file(root)).unwrap();

    let all_modules = [
        "programs",
        "hunter",
        "autoruns",
        "windows-apps",
        "browser-extensions",
        "browser-cleaner",
        "junk-files",
        "backups",
        "trace-logs",
        "windows-tools",
        "history",
    ];
    let mut cases = Vec::new();
    let mut injected = baseline.clone();
    injected["approval_fingerprint"] = json!("0123456789abcdef");
    cases.push(("approval fingerprint injection", injected));
    let mut oversized_font = baseline.clone();
    oversized_font["font_scale"] = json!(3.0);
    cases.push(("out-of-range font scale", oversized_font));
    let mut wrong_font_scale_type = baseline.clone();
    wrong_font_scale_type["font_scale"] = json!("large");
    cases.push(("wrong font scale type", wrong_font_scale_type));
    let mut bad_font_family = baseline.clone();
    bad_font_family["font_family"] = json!("script;rm");
    cases.push(("unknown font family", bad_font_family));
    let mut bad_accent = baseline.clone();
    bad_accent["accent_color"] = json!("#0264ff");
    cases.push(("unknown accent preset", bad_accent));
    let mut bad_language = baseline.clone();
    bad_language["language"] = json!("en; drop table");
    cases.push(("malformed language tag", bad_language));
    let mut hidden_start = baseline.clone();
    hidden_start["hidden_modules"] = json!(["trace-logs"]);
    cases.push(("hidden start module", hidden_start));
    let mut unknown_hidden = baseline.clone();
    unknown_hidden["hidden_modules"] = json!(["not-a-module"]);
    cases.push(("unknown hidden module", unknown_hidden));
    let mut hide_all = baseline.clone();
    hide_all["hidden_modules"] = json!(all_modules);
    cases.push(("hiding every module", hide_all));
    let mut wrong_schema = baseline.clone();
    wrong_schema["schema_version"] = json!(2);
    cases.push(("unsupported schema", wrong_schema));
    let mut duplicate_hidden = baseline.clone();
    duplicate_hidden["hidden_modules"] = json!(["hunter", "hunter"]);
    cases.push(("duplicate hidden module", duplicate_hidden));
    let mut bad_update_key = baseline.clone();
    bad_update_key["update_verifying_key"] = json!("not hex");
    cases.push(("malformed update verifying key", bad_update_key));
    let mut insecure_manifest = baseline.clone();
    insecure_manifest["update_manifest_url"] = json!("http://updates.example/manifest.json");
    cases.push(("non-https update manifest", insecure_manifest));

    for (name, document) in cases {
        let output = import_document(root, &document);
        assert_eq!(
            output.status.code(),
            Some(4),
            "{name} did not exit target_invalid: {}",
            String::from_utf8_lossy(&output.stderr)
        );
        let error: Value = serde_json::from_slice(&output.stderr).unwrap();
        assert_eq!(error["error"]["class"], "target_invalid");
        assert_eq!(
            fs::read(settings_file(root)).unwrap(),
            baseline_bytes,
            "{name} mutated existing settings"
        );
    }

    let malformed_path = root.join("malformed.json");
    fs::write(&malformed_path, b"{not json").unwrap();
    let malformed = cli(root)
        .args(["settings", "import"])
        .arg(&malformed_path)
        .output()
        .unwrap();
    assert_eq!(malformed.status.code(), Some(4));
    assert_eq!(
        fs::read(settings_file(root)).unwrap(),
        baseline_bytes,
        "malformed JSON mutated existing settings"
    );
}

#[test]
fn missing_or_corrupt_settings_fall_back_to_defaults_without_data_loss() {
    let temp = tempfile::tempdir().unwrap();
    let root = temp.path();

    let missing = show_settings(root);
    assert_eq!(missing["theme"], "dark");
    assert_eq!(missing["font_scale"], 1.0);
    assert_eq!(missing["language"], "en");
    assert!(!settings_file(root).exists());

    fs::create_dir_all(settings_file(root).parent().unwrap()).unwrap();
    fs::write(settings_file(root), b"{not valid json").unwrap();
    let corrupt = show_settings(root);
    assert_eq!(corrupt["theme"], "dark");
    assert_eq!(corrupt["font_scale"], 1.0);
    assert_eq!(corrupt["language"], "en");
    assert_eq!(
        fs::read(settings_file(root)).unwrap(),
        b"{not valid json",
        "reading corrupt settings must not delete the operator's file"
    );

    let export_path = root.join("defaults-export.json");
    let exported = cli(root)
        .args(["settings", "export"])
        .arg(&export_path)
        .output()
        .unwrap();
    assert!(exported.status.success());
    let exported_document: Value =
        serde_json::from_slice(&fs::read(&export_path).unwrap()).unwrap();
    assert_eq!(exported_document["theme"], "dark");
}
