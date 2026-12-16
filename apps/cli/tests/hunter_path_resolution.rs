#![cfg(windows)]

//! End-to-end coverage for the hunter filesystem-target resolution contract
//! (issue #30): dropped files and `.lnk` shortcuts resolve to installed
//! products exclusively through their target paths matched against inventory
//! install locations — never through file or shortcut names. Every test
//! drives the real `wcleaner-cli` binary against a synthetic inventory
//! fixture in a temporary directory; nothing touches the host inventory or
//! any real install location.

use std::path::{Path, PathBuf};
use std::process::Command;

use wcleaner_core::RegistryView;
use wcleaner_windows::{DesktopInstallDiscoveryFixture, DesktopInstallSourceRecord};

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

fn short_path_name(path: &Path) -> Option<PathBuf> {
    use std::os::windows::ffi::{OsStrExt, OsStringExt};
    use windows_sys::Win32::Storage::FileSystem::GetShortPathNameW;

    let input = path
        .as_os_str()
        .encode_wide()
        .chain(std::iter::once(0))
        .collect::<Vec<_>>();
    let mut output = vec![0u16; 32768];
    // SAFETY: `input` is null-terminated UTF-16 and `output` is writable for
    // the exact element capacity passed to the synchronous API. Only the
    // returned in-bounds initialized prefix is read.
    let length =
        unsafe { GetShortPathNameW(input.as_ptr(), output.as_mut_ptr(), output.len() as u32) };
    if length == 0 || length as usize >= output.len() {
        None
    } else {
        Some(PathBuf::from(std::ffi::OsString::from_wide(
            &output[..length as usize],
        )))
    }
}

const UNINSTALL_ROOT: &str = r"Software\Microsoft\Windows\CurrentVersion\Uninstall";

const OUTER_NAME: &str = "WCleaner Hunter Outer Fixture";
const INNER_NAME: &str = "WCleaner Hunter Inner Fixture";
const ELSEWHERE_NAME: &str = "WCleaner Hunter Elsewhere Fixture";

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
    serde_json::from_slice(&output.stdout).unwrap_or_else(|error| {
        panic!(
            "CLI stdout was not JSON: {error}; stdout={}",
            String::from_utf8_lossy(&output.stdout)
        )
    })
}

fn uninstall_record(
    key_child: &str,
    display_name: &str,
    install_location: &str,
) -> DesktopInstallSourceRecord {
    DesktopInstallSourceRecord::UninstallRegistry {
        registry_key: format!(r"HKCU\{UNINSTALL_ROOT}\{key_child}"),
        registry_view: RegistryView::X64,
        display_name: display_name.into(),
        version: Some("1.0.0".into()),
        publisher: Some("WCleaner Fixture Publisher".into()),
        install_location: Some(install_location.into()),
        uninstall_command: Some(format!(r"{install_location}\uninstall.exe")),
        quiet_uninstall_command: None,
        product_id: None,
        owner_sid: None,
        size_bytes: Some(1024),
        system_component: false,
    }
}

/// The fixture lab layout: a broad outer install root, a product nested
/// deeper inside it (both contain anything under the inner root), and an
/// unrelated product elsewhere. This is the ambiguous-shortcut shape the
/// acceptance criterion names: two install roots competing for one target.
struct HunterLab {
    _temp: tempfile::TempDir,
    root: PathBuf,
    fixture_path: PathBuf,
    inner_root: PathBuf,
    elsewhere_root: PathBuf,
}

fn create_lab() -> HunterLab {
    let temp = tempfile::TempDir::new().unwrap();
    // GitHub's Windows runners expose %TEMP% through the 8.3 RUNNER~1 alias,
    // while the shell reads an existing shortcut target back in long form.
    // Build the inventory lab in the same long spelling the shell will return
    // so the exact target-evidence assertion remains a direct round-trip;
    // matcher equivalence for the alias spelling itself is covered separately.
    let canonical_temp = canonical_fixture_path(temp.path());
    let root = canonical_temp.join("lab");
    let outer_root = root.join("Programs").join("Outer");
    let inner_root = outer_root.join("Inner");
    let elsewhere_root = root.join("Programs").join("Elsewhere");
    for directory in [&outer_root, &inner_root, &elsewhere_root] {
        std::fs::create_dir_all(directory).unwrap();
    }
    let location = |path: &Path| path.display().to_string();
    let document = DesktopInstallDiscoveryFixture::new(vec![
        uninstall_record("HunterOuterFixture", OUTER_NAME, &location(&outer_root)),
        uninstall_record("HunterInnerFixture", INNER_NAME, &location(&inner_root)),
        uninstall_record(
            "HunterElsewhereFixture",
            ELSEWHERE_NAME,
            &location(&elsewhere_root),
        ),
    ]);
    let fixture_path = temp.path().join("inventory-fixture.json");
    std::fs::write(&fixture_path, serde_json::to_vec_pretty(&document).unwrap()).unwrap();
    HunterLab {
        _temp: temp,
        root,
        fixture_path,
        inner_root,
        elsewhere_root,
    }
}

fn write_executable(path: &Path) {
    if let Some(parent) = path.parent() {
        std::fs::create_dir_all(parent).unwrap();
    }
    std::fs::write(path, b"fixture executable").unwrap();
}

fn resolve_file_args<'a>(path: &'a str, fixture: &'a Path) -> Vec<&'a str> {
    vec![
        "hunter",
        "resolve-file",
        "--path",
        path,
        "--inventory-fixture",
        fixture.to_str().unwrap(),
    ]
}

fn candidate_names(json: &serde_json::Value) -> Vec<String> {
    json["candidates"]
        .as_array()
        .expect("candidates must be an array")
        .iter()
        .map(|candidate| candidate["display_name"].as_str().unwrap().to_string())
        .collect()
}

#[test]
fn resolve_file_matches_single_inventory_root_by_path() {
    let lab = create_lab();
    let exe = lab.elsewhere_root.join("app.exe");
    write_executable(&exe);
    let json = cli_json(&resolve_file_args(
        &exe.display().to_string(),
        &lab.fixture_path,
    ));
    assert_eq!(json["resolution_state"], "matched");
    assert_eq!(
        json["inventory_match"]["display_name"], ELSEWHERE_NAME,
        "identity must come from the install location containing the file"
    );
    assert_eq!(candidate_names(&json), vec![ELSEWHERE_NAME.to_string()]);
    assert_eq!(json["ambiguous_candidates"], 0);
}

#[test]
fn resolve_file_short_name_alias_matches_the_same_inventory_root() {
    let lab = create_lab();
    let exe = lab.elsewhere_root.join("aliased.exe");
    write_executable(&exe);
    // On the hosted Windows runners this reintroduces the real RUNNER~1
    // spelling deliberately: the lab inventory is long-form, the dropped path
    // is the 8.3 alias for the same file, and identity must still match.
    // Where a volume has 8.3 names disabled the API returns the long path, so
    // the hermetic assertion remains valid rather than environment-dependent.
    let aliased_exe = short_path_name(&exe).unwrap_or_else(|| exe.clone());
    let aliased = aliased_exe.display().to_string();
    let json = cli_json(&resolve_file_args(&aliased, &lab.fixture_path));
    assert_eq!(json["resolution_state"], "matched");
    assert_eq!(json["inventory_match"]["display_name"], ELSEWHERE_NAME);
    assert_eq!(candidate_names(&json), vec![ELSEWHERE_NAME.to_string()]);

    // The original runner failure was the inverse spelling mismatch: the
    // shell produced a long target while the inventory fixture still carried
    // the 8.3 root. Rebuild the fixture in that shape and resolve a real
    // shortcut so both directions of the namespace-equivalence rule stay
    // covered end to end.
    let short_elsewhere =
        short_path_name(&lab.elsewhere_root).unwrap_or_else(|| lab.elsewhere_root.clone());
    let short_location = short_elsewhere.display().to_string();
    let document = DesktopInstallDiscoveryFixture::new(vec![uninstall_record(
        "HunterElsewhereFixture",
        ELSEWHERE_NAME,
        &short_location,
    )]);
    std::fs::write(
        &lab.fixture_path,
        serde_json::to_vec_pretty(&document).unwrap(),
    )
    .unwrap();
    let inverse_link = lab.root.join("inverse-alias.lnk");
    wcleaner_windows::create_shortcut_link(
        &inverse_link.display().to_string(),
        &exe.display().to_string(),
        "",
    )
    .unwrap();
    let json = cli_json(&[
        "hunter",
        "resolve-shortcut",
        "--path",
        &inverse_link.display().to_string(),
        "--inventory-fixture",
        lab.fixture_path.to_str().unwrap(),
    ]);
    assert_eq!(json["resolution_state"], "matched");
    assert_eq!(json["inventory_match"]["display_name"], ELSEWHERE_NAME);
    assert_eq!(candidate_names(&json), vec![ELSEWHERE_NAME.to_string()]);
}

#[test]
fn resolve_file_reports_every_ambiguous_candidate_deepest_first() {
    let lab = create_lab();
    let exe = lab.inner_root.join("nested.exe");
    write_executable(&exe);
    let json = cli_json(&resolve_file_args(
        &exe.display().to_string(),
        &lab.fixture_path,
    ));
    assert_eq!(
        json["resolution_state"], "ambiguous",
        "nested install roots competing for one target are explicit ambiguity"
    );
    assert_eq!(
        candidate_names(&json),
        vec![INNER_NAME.to_string(), OUTER_NAME.to_string()],
        "every candidate must be emitted deepest-first so the review can see \
         the competing identities rather than a hidden first-match guess"
    );
    assert_eq!(json["ambiguous_candidates"], 1);
}

#[test]
fn resolve_file_outside_inventory_is_safe_unresolved_even_with_product_name() {
    let lab = create_lab();
    // The file name impersonates a fixture product exactly. Because identity
    // never comes from names, a path outside every install location must
    // stay unresolved — this is the never-select-by-title leg of the
    // acceptance criterion applied to filesystem targets.
    let exe = lab.root.join(format!("{ELSEWHERE_NAME}.exe"));
    write_executable(&exe);
    let json = cli_json(&resolve_file_args(
        &exe.display().to_string(),
        &lab.fixture_path,
    ));
    assert_eq!(json["resolution_state"], "unresolved");
    assert!(json["inventory_match"].is_null());
    assert!(candidate_names(&json).is_empty());
}

#[test]
fn resolve_file_rejects_missing_file() {
    let lab = create_lab();
    let missing = lab.root.join("does-not-exist.exe");
    let output = cli_output(&resolve_file_args(
        &missing.display().to_string(),
        &lab.fixture_path,
    ));
    assert!(
        !output.status.success(),
        "a dropped path that does not exist must be rejected, not resolved"
    );
    assert!(
        String::from_utf8_lossy(&output.stderr).contains("does not exist"),
        "stderr should explain the rejection: {}",
        String::from_utf8_lossy(&output.stderr)
    );
}

#[test]
fn resolve_shortcut_follows_lnk_target_not_the_shortcut_name() {
    let lab = create_lab();
    let exe = lab.elsewhere_root.join("target.exe");
    write_executable(&exe);
    // The shortcut's file name impersonates the wrong product on purpose:
    // identity must still come from the resolved target path alone.
    let link = lab.root.join(format!("{OUTER_NAME}.lnk"));
    wcleaner_windows::create_shortcut_link(
        &link.display().to_string(),
        &exe.display().to_string(),
        "/fixture-argument",
    )
    .unwrap();
    let json = cli_json(&[
        "hunter",
        "resolve-shortcut",
        "--path",
        &link.display().to_string(),
        "--inventory-fixture",
        lab.fixture_path.to_str().unwrap(),
    ]);
    assert_eq!(json["resolution_state"], "matched");
    assert_eq!(
        json["inventory_match"]["display_name"], ELSEWHERE_NAME,
        "the shortcut name points at OUTER but the target lives in ELSEWHERE; \
         only the target path may decide identity"
    );
    assert_eq!(
        json["resolved"]["target_path"]
            .as_str()
            .unwrap()
            .replace('/', "\\")
            .to_lowercase(),
        exe.display().to_string().replace('/', "\\").to_lowercase(),
        "the resolved shortcut target evidence round-trips"
    );
    assert_eq!(json["resolved"]["arguments"], "/fixture-argument");
}

#[test]
fn resolve_shortcut_nested_target_is_explicit_ambiguity() {
    let lab = create_lab();
    let exe = lab.inner_root.join("nested-target.exe");
    write_executable(&exe);
    let link = lab.root.join("nested-shortcut.lnk");
    wcleaner_windows::create_shortcut_link(
        &link.display().to_string(),
        &exe.display().to_string(),
        "",
    )
    .unwrap();
    let json = cli_json(&[
        "hunter",
        "resolve-shortcut",
        "--path",
        &link.display().to_string(),
        "--inventory-fixture",
        lab.fixture_path.to_str().unwrap(),
    ]);
    assert_eq!(json["resolution_state"], "ambiguous");
    assert_eq!(
        candidate_names(&json),
        vec![INNER_NAME.to_string(), OUTER_NAME.to_string()],
    );
}

#[test]
fn resolve_file_lnk_drop_resolves_through_the_same_rule() {
    let lab = create_lab();
    let exe = lab.inner_root.join("dropped-target.exe");
    write_executable(&exe);
    let link = lab.root.join("dropped.lnk");
    wcleaner_windows::create_shortcut_link(
        &link.display().to_string(),
        &exe.display().to_string(),
        "",
    )
    .unwrap();
    // A dropped .lnk resolves through its target exactly like a desktop
    // shortcut: the dropped file path itself never participates in identity.
    let json = cli_json(&resolve_file_args(
        &link.display().to_string(),
        &lab.fixture_path,
    ));
    assert_eq!(json["resolution_state"], "ambiguous");
    assert_eq!(
        candidate_names(&json),
        vec![INNER_NAME.to_string(), OUTER_NAME.to_string()],
    );
    assert!(
        json["target"]
            .as_str()
            .unwrap()
            .to_lowercase()
            .ends_with("dropped-target.exe"),
        "the emitted target is the shortcut target, not the .lnk: {}",
        json["target"]
    );
}

#[test]
fn resolve_shortcut_rejects_non_lnk_input() {
    let lab = create_lab();
    let exe = lab.elsewhere_root.join("plain.exe");
    write_executable(&exe);
    let output = cli_output(&[
        "hunter",
        "resolve-shortcut",
        "--path",
        &exe.display().to_string(),
        "--inventory-fixture",
        lab.fixture_path.to_str().unwrap(),
    ]);
    assert!(
        !output.status.success(),
        "resolve-shortcut must refuse direct executables; resolve-file owns those"
    );
}
