#![cfg(windows)]

use std::process::Command;
use std::sync::atomic::{AtomicUsize, Ordering};

static NEXT_FIXTURE: AtomicUsize = AtomicUsize::new(0);

struct RegistryFixture {
    root: String,
}

impl RegistryFixture {
    fn new(test_name: &str) -> Self {
        let sequence = NEXT_FIXTURE.fetch_add(1, Ordering::Relaxed);
        let nanos = std::time::SystemTime::now()
            .duration_since(std::time::UNIX_EPOCH)
            .unwrap()
            .as_nanos();
        let root = format!(
            r"HKCU\Software\WCleaner\Fixtures\wc21-{test_name}-{}-{sequence}-{nanos}",
            std::process::id()
        );
        Self { root }
    }

    fn shared_key(&self) -> String {
        format!(r"{}\Shared", self.root)
    }
}

impl Drop for RegistryFixture {
    fn drop(&mut self) {
        let _ =
            wcleaner_windows::delete_registry_key(&wcleaner_core::RegistryView::X64, &self.root);
    }
}

fn fixture_hkcu_relative(key_path: &str) -> String {
    let normalized = key_path.replace('/', "\\");
    if !normalized
        .get(..5)
        .is_some_and(|prefix| prefix.eq_ignore_ascii_case("hkcu\\"))
    {
        panic!("fixture registry keys must stay under HKCU");
    }
    normalized[5..].to_string()
}

fn create_fixture_hkcu_key(key_path: &str) {
    let relative = fixture_hkcu_relative(key_path);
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
}

fn registry_string_bytes(value: &str) -> Vec<u8> {
    value
        .encode_utf16()
        .chain(std::iter::once(0))
        .flat_map(|unit| unit.to_le_bytes())
        .collect()
}

fn write_fixture_string(key_path: &str, value_name: &str, data: &str) {
    create_fixture_hkcu_key(key_path);
    let relative = fixture_hkcu_relative(key_path);
    let mut options = windows_registry::CURRENT_USER.options();
    options.read().write().wow64_64();
    let key = options
        .open(&relative)
        .unwrap_or_else(|error| panic!("failed to open fixture key {key_path}: {error}"));
    key.set_bytes(
        value_name,
        windows_registry::Type::String,
        &registry_string_bytes(data),
    )
    .unwrap_or_else(|error| {
        panic!("failed to write fixture value {key_path}::{value_name}: {error}")
    });
}

fn normalized_registry_path(key_path: &str) -> String {
    key_path
        .replace('/', "\\")
        .trim_end_matches('\\')
        .to_ascii_lowercase()
}

fn cli_json(args: &[&str]) -> serde_json::Value {
    let output = Command::new(env!("CARGO_BIN_EXE_wcleaner-cli"))
        .args(args)
        .output()
        .unwrap();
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

fn scan_shared_key(key_path: &str, view: &str, extra_args: &[&str]) -> serde_json::Value {
    let mut args = vec![
        "scan",
        "registry",
        "--key",
        key_path,
        "--view",
        view,
        "--shared",
        "--match",
        "wc21-fixture",
    ];
    args.extend_from_slice(extra_args);
    cli_json(&args)
}

fn scan_owned_key(key_path: &str) -> serde_json::Value {
    cli_json(&["scan", "registry", "--key", key_path])
}

fn candidates(report: &serde_json::Value) -> &[serde_json::Value] {
    report["candidates"]
        .as_array()
        .unwrap_or_else(|| panic!("missing candidates array: {report}"))
}

fn issues(report: &serde_json::Value) -> &[serde_json::Value] {
    report["issues"]
        .as_array()
        .unwrap_or_else(|| panic!("missing issues array: {report}"))
}

fn issue_details(report: &serde_json::Value) -> String {
    issues(report)
        .iter()
        .filter_map(|issue| issue["detail"].as_str())
        .collect::<Vec<_>>()
        .join("\n")
}

fn write_shared_fixture(fixture: &RegistryFixture) -> String {
    let shared_key = fixture.shared_key();
    write_fixture_string(
        &shared_key,
        "Wc21FixtureInstallDir",
        r"C:\Program Files\wc21-fixture",
    );
    write_fixture_string(&shared_key, "UnrelatedProduct", r"C:\Other\unrelated");
    let child_key = format!(r"{shared_key}\Child");
    write_fixture_string(&child_key, "ChildUnrelated", r"C:\Other\child");
    shared_key
}

#[test]
fn cli_shared_key_scan_proposes_only_matching_owned_value() {
    let fixture = RegistryFixture::new("shared-value");
    let shared_key = write_shared_fixture(&fixture);

    let report = scan_shared_key(&shared_key, "x64", &[]);

    assert_eq!(report["truncated"].as_bool(), Some(false));
    assert_eq!(report["cancelled"].as_bool(), Some(false));
    assert!(
        issues(&report).is_empty(),
        "unexpected scan issues: {}",
        serde_json::to_string_pretty(&report).unwrap()
    );
    let found = candidates(&report);
    assert_eq!(
        found.len(),
        1,
        "shared fixture should produce exactly one value candidate: {report}"
    );
    let candidate = &found[0];
    assert_eq!(candidate["kind"].as_str(), Some("Value"));
    assert_eq!(
        candidate["value_name"].as_str(),
        Some("Wc21FixtureInstallDir")
    );
    assert_eq!(
        candidate["key_path"].as_str(),
        Some(normalized_registry_path(&shared_key).as_str())
    );
    assert_eq!(candidate["view"].as_str(), Some("X64"));
    assert_eq!(candidate["shared_parent"].as_bool(), Some(true));
    assert!(
        found
            .iter()
            .all(|entry| entry["kind"].as_str() != Some("Key")),
        "the shared parent or its child must not become key candidates: {report}"
    );
    assert_eq!(
        candidate["assessment"]["disposition"].as_str(),
        Some("Candidate")
    );
    let reasons = candidate["assessment"]["reasons"].to_string();
    assert!(
        reasons.contains("explicit CLI registry scan root"),
        "candidate lost root ownership evidence: {reasons}"
    );
    assert!(
        reasons.contains("value in shared key matched owned install term"),
        "candidate lost shared-key match evidence: {reasons}"
    );
}

#[test]
fn cli_registry_scan_preserves_requested_view_identity() {
    let fixture = RegistryFixture::new("view-identity");
    let shared_key = write_shared_fixture(&fixture);

    for (choice, expected) in [("x64", "X64"), ("x86", "X86")] {
        let report = scan_shared_key(&shared_key, choice, &[]);
        let found = candidates(&report);
        assert_eq!(found.len(), 1, "unexpected {choice} scan result: {report}");
        assert_eq!(found[0]["view"].as_str(), Some(expected));
    }
}

#[test]
fn cli_registry_exclusion_suppresses_fixture_branch_end_to_end() {
    let fixture = RegistryFixture::new("exclusion");
    let shared_key = write_shared_fixture(&fixture);
    let baseline = scan_shared_key(&shared_key, "x64", &[]);
    assert_eq!(candidates(&baseline).len(), 1);

    let excluded = scan_shared_key(&shared_key, "x64", &["--exclude", &shared_key]);

    assert!(
        candidates(&excluded).is_empty(),
        "excluded fixture branch still produced candidates: {excluded}"
    );
    assert!(
        issues(&excluded).is_empty(),
        "excluded fixture branch should be skipped before traversal: {excluded}"
    );
    assert_eq!(excluded["cancelled"].as_bool(), Some(false));
}

#[test]
fn cli_reports_missing_and_out_of_scope_registry_roots_without_candidates() {
    let fixture = RegistryFixture::new("unavailable");
    create_fixture_hkcu_key(&fixture.root);
    let missing_key = format!(r"{}\DoesNotExist", fixture.root);

    let missing = scan_owned_key(&missing_key);

    assert!(
        candidates(&missing).is_empty(),
        "missing fixture key produced a guessed candidate: {missing}"
    );
    let missing_issues = issue_details(&missing);
    assert!(
        missing_issues.contains("values unavailable"),
        "missing key did not report value enumeration failure: {missing_issues}"
    );
    assert!(
        missing_issues.contains("subkeys unavailable"),
        "missing key did not report subkey enumeration failure: {missing_issues}"
    );
    let expected_missing_key = normalized_registry_path(&missing_key);
    assert!(
        issues(&missing)
            .iter()
            .any(|issue| { issue["key_path"].as_str() == Some(expected_missing_key.as_str()) }),
        "missing key issue lost the exact parent context: {missing}"
    );

    let out_of_scope = scan_owned_key(r"HKCR\Software\WCleaner\OutOfScopeFixture");

    assert!(
        candidates(&out_of_scope).is_empty(),
        "out-of-scope hive produced a guessed candidate: {out_of_scope}"
    );
    let hive_issues = issue_details(&out_of_scope);
    assert!(
        hive_issues.contains("registry scan path must start"),
        "out-of-scope hive was not reported explicitly: {hive_issues}"
    );

    let broad_user_hive = scan_owned_key(r"HKU\S-1-5-18");

    assert!(
        candidates(&broad_user_hive).is_empty(),
        "broad user-hive root produced a guessed candidate: {broad_user_hive}"
    );
    let broad_hive_issues = issue_details(&broad_user_hive);
    assert!(
        broad_hive_issues.contains("must include a key below HKU"),
        "broad user-hive root was not rejected explicitly: {broad_hive_issues}"
    );
}

#[test]
fn cli_explicit_loaded_user_hive_scan_is_opt_in() {
    let fixture = RegistryFixture::new("user-hive");
    let shared_key = write_shared_fixture(&fixture);
    let sid = wcleaner_windows::current_user_sid()
        .expect("current user SID is required for the loaded-hive fixture");
    let hkcu_relative = shared_key
        .strip_prefix(r"HKCU\")
        .expect("fixture key must use the HKCU prefix");
    for hive_prefix in ["HKU", "HKEY_USERS"] {
        let user_hive_key = format!(r"{hive_prefix}\{sid}\{hkcu_relative}");

        let report = scan_shared_key(&user_hive_key, "x64", &[]);

        let found = candidates(&report);
        assert_eq!(
            found.len(),
            1,
            "explicit loaded user hive did not scan the fixture through {hive_prefix}: {report}"
        );
        assert_eq!(
            found[0]["key_path"].as_str(),
            Some(normalized_registry_path(&user_hive_key).as_str())
        );
        assert_eq!(found[0]["kind"].as_str(), Some("Value"));
    }
}

#[test]
fn cli_registry_scan_does_not_require_the_elevated_worker_sibling() {
    let fixture = RegistryFixture::new("browse-without-worker");
    let shared_key = write_shared_fixture(&fixture);
    let temp = tempfile::tempdir().unwrap();
    let copied_cli = temp.path().join("wcleaner-cli-copy.exe");
    std::fs::copy(env!("CARGO_BIN_EXE_wcleaner-cli"), &copied_cli).unwrap();
    assert!(
        !temp.path().join("wcleaner-elevated-worker.exe").exists(),
        "test setup must not contain the elevated worker beside the copied CLI"
    );

    let output = Command::new(&copied_cli)
        .args([
            "scan",
            "registry",
            "--key",
            &shared_key,
            "--view",
            "x64",
            "--shared",
            "--match",
            "wc21-fixture",
        ])
        .output()
        .unwrap();

    assert!(
        output.status.success(),
        "read-only registry browsing failed without the elevated worker: status={:?}\nstdout={}\nstderr={}",
        output.status,
        String::from_utf8_lossy(&output.stdout),
        String::from_utf8_lossy(&output.stderr)
    );
    let report: serde_json::Value = serde_json::from_slice(&output.stdout).unwrap();
    assert_eq!(candidates(&report).len(), 1, "{report}");
    assert_eq!(report["cancelled"].as_bool(), Some(false));
}
