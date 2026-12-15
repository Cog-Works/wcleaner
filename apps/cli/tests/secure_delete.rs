#![cfg(windows)]

use std::path::{Path, PathBuf};
use std::process::{Command, Output};

fn cli_output(args: &[String], envs: &[(&str, &Path)]) -> Output {
    let mut command = Command::new(env!("CARGO_BIN_EXE_wcleaner-cli"));
    command.args(args);
    for (name, value) in envs {
        command.env(name, value);
    }
    command.output().unwrap()
}

fn cli_error(args: &[String], envs: &[(&str, &Path)]) -> (i32, serde_json::Value, String) {
    let output = cli_output(args, envs);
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

fn secure_delete_args(path: &Path, database: &Path, scan_only: bool) -> Vec<String> {
    let mut args = vec![
        "secure-delete".into(),
        "--path".into(),
        path.display().to_string(),
        "--database".into(),
        database.display().to_string(),
    ];
    if scan_only {
        args.push("--scan-only".into());
    }
    args
}

fn scan_only_json(path: &Path, database: &Path, vault: &Path) -> serde_json::Value {
    let output = cli_output(
        &secure_delete_args(path, database, true),
        &[("WCLEANER_BACKUP_VAULT", vault)],
    );
    assert!(
        output.status.success(),
        "scan-only failed: status={:?}\nstdout={}\nstderr={}",
        output.status,
        String::from_utf8_lossy(&output.stdout),
        String::from_utf8_lossy(&output.stderr)
    );
    serde_json::from_slice(&output.stdout).unwrap_or_else(|error| {
        panic!(
            "scan-only stdout was not JSON: {error}; stdout={}",
            String::from_utf8_lossy(&output.stdout)
        )
    })
}

fn unavailable_drive_letter() -> char {
    for letter in ('A'..='Z').rev() {
        let drive = format!("{letter}:");
        let root = format!("{letter}:\\");
        if !Path::new(&root).exists() && wcleaner_windows::volume_space_info(&drive).is_err() {
            return letter;
        }
    }
    panic!("secure-delete device test requires at least one unmapped drive letter")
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

#[test]
fn scan_only_reviews_exact_fixture_without_mutation() {
    let temp = tempfile::tempdir().unwrap();
    let target = temp.path().join("review-me.txt");
    let database = temp.path().join("history.db");
    let vault = temp.path().join("vault");
    std::fs::write(&target, b"synthetic secure-delete fixture").unwrap();

    let json = scan_only_json(&target, &database, &vault);

    assert_eq!(json["scan_only"].as_bool(), Some(true));
    assert_eq!(json["mutation_enabled"].as_bool(), Some(false));
    assert_eq!(json["irreversible_if_confirmed"].as_bool(), Some(true));
    assert_eq!(json["preview"]["fingerprint"].as_str().unwrap().len(), 64);
    assert_eq!(json["preview"]["files"].as_u64(), Some(1));
    assert!(json["device"]["drive_type"].as_str().is_some());
    assert_eq!(
        std::fs::read(&target).unwrap(),
        b"synthetic secure-delete fixture"
    );
    assert!(
        !database.exists(),
        "read-only review created a history database"
    );
}

#[test]
fn missing_irreversible_confirmation_is_approval_error_and_changes_nothing() {
    let temp = tempfile::tempdir().unwrap();
    let target = temp.path().join("cancel-before-confirm.txt");
    let database = temp.path().join("history.db");
    let vault = temp.path().join("vault");
    std::fs::write(&target, b"must survive").unwrap();

    let (code, error, stdout) = cli_error(
        &secure_delete_args(&target, &database, false),
        &[("WCLEANER_BACKUP_VAULT", &vault)],
    );

    assert_eq!(code, 3, "{error}");
    assert_eq!(error["error"]["class"].as_str(), Some("approval_required"));
    assert!(
        error["error"]["message"]
            .as_str()
            .unwrap()
            .contains("--confirm-irreversible"),
        "{error}"
    );
    assert!(stdout.is_empty(), "unexpected stdout: {stdout}");
    assert_eq!(std::fs::read(&target).unwrap(), b"must survive");
    assert!(
        !database.exists(),
        "cancelled operation created a history database"
    );
}

#[test]
fn confirmation_without_review_fingerprint_is_approval_error_and_changes_nothing() {
    let temp = tempfile::tempdir().unwrap();
    let target = temp.path().join("missing-reviewed-fingerprint.txt");
    let database = temp.path().join("history.db");
    let vault = temp.path().join("vault");
    std::fs::write(&target, b"must survive").unwrap();

    let mut args = secure_delete_args(&target, &database, false);
    args.push("--confirm-irreversible".into());
    let (code, error, _stdout) = cli_error(&args, &[("WCLEANER_BACKUP_VAULT", &vault)]);

    assert_eq!(code, 3, "{error}");
    assert_eq!(error["error"]["class"].as_str(), Some("approval_required"));
    assert!(
        error["error"]["message"]
            .as_str()
            .unwrap()
            .contains("--approval-fingerprint"),
        "{error}"
    );
    assert_eq!(std::fs::read(&target).unwrap(), b"must survive");
    assert!(
        !database.exists(),
        "unreviewed operation created a history database"
    );
}

#[test]
fn stale_review_fingerprint_is_rejected_before_elevation_or_mutation() {
    let temp = tempfile::tempdir().unwrap();
    let target = temp.path().join("changed-after-review.txt");
    let database = temp.path().join("history.db");
    let vault = temp.path().join("vault");
    std::fs::write(&target, b"before review").unwrap();
    let scan = scan_only_json(&target, &database, &vault);
    let fingerprint = scan["preview"]["fingerprint"].as_str().unwrap();
    std::fs::write(&target, b"changed after review").unwrap();

    let mut args = secure_delete_args(&target, &database, false);
    args.push("--confirm-irreversible".into());
    args.push("--approval-fingerprint".into());
    args.push(fingerprint.into());
    let (code, error, _stdout) = cli_error(&args, &[("WCLEANER_BACKUP_VAULT", &vault)]);

    assert_eq!(code, 3, "{error}");
    assert_eq!(error["error"]["class"].as_str(), Some("approval_required"));
    assert!(
        error["error"]["message"]
            .as_str()
            .unwrap()
            .contains("changed since review"),
        "{error}"
    );
    assert_eq!(std::fs::read(&target).unwrap(), b"changed after review");
    assert!(
        !database.exists(),
        "rejected operation created a history database"
    );
}

#[test]
fn confirmed_secure_delete_fails_closed_when_the_elevated_worker_is_unavailable() {
    let temp = tempfile::tempdir().unwrap();
    let target = temp.path().join("must-survive-launch-failure.txt");
    let database = temp.path().join("history.db");
    let vault = temp.path().join("vault");
    std::fs::write(&target, b"must survive launch failure").unwrap();
    let scan = scan_only_json(&target, &database, &vault);
    let fingerprint = scan["preview"]["fingerprint"].as_str().unwrap();

    let isolated = temp.path().join("isolated-cli");
    std::fs::create_dir(&isolated).unwrap();
    let copied_cli = isolated.join("wcleaner-cli-copy.exe");
    std::fs::copy(env!("CARGO_BIN_EXE_wcleaner-cli"), &copied_cli).unwrap();
    assert!(
        !isolated.join("wcleaner-elevated-worker.exe").exists(),
        "test setup must not contain the elevated worker beside the copied CLI"
    );
    let mut args = secure_delete_args(&target, &database, false);
    args.push("--confirm-irreversible".into());
    args.push("--approval-fingerprint".into());
    args.push(fingerprint.into());

    let output = Command::new(&copied_cli)
        .args(&args)
        .env("WCLEANER_BACKUP_VAULT", &vault)
        .output()
        .unwrap();

    assert!(
        !output.status.success(),
        "secure deletion unexpectedly succeeded without the elevated worker: stdout={}",
        String::from_utf8_lossy(&output.stdout)
    );
    assert!(
        String::from_utf8_lossy(&output.stderr).contains("elevated worker"),
        "failure did not identify the elevated worker launch boundary: {}",
        String::from_utf8_lossy(&output.stderr)
    );
    assert_eq!(
        std::fs::read(&target).unwrap(),
        b"must survive launch failure",
        "failed worker launch must not mutate the reviewed target"
    );
    assert!(
        !database.exists(),
        "failed worker launch created a history database"
    );
}

#[test]
fn exact_user_data_root_requires_explicit_allowance_before_review() {
    let temp = tempfile::tempdir().unwrap();
    let database = temp.path().join("history.db");
    let vault = temp.path().join("vault");
    let target = temp.path().join("Downloads");

    let (code, error, stdout) = cli_error(
        &secure_delete_args(&target, &database, true),
        &[("WCLEANER_BACKUP_VAULT", &vault)],
    );

    assert_eq!(code, 3, "{error}");
    assert_eq!(error["error"]["class"].as_str(), Some("approval_required"));
    assert!(
        error["error"]["message"]
            .as_str()
            .unwrap()
            .contains("--allow-user-data"),
        "{error}"
    );
    assert!(
        !stdout.contains("already_absent"),
        "protected user-data root must not become a successful no-op: {stdout}"
    );
}

#[test]
fn short_name_user_data_alias_requires_explicit_allowance_before_review() {
    let temp = tempfile::tempdir().unwrap();
    let database = temp.path().join("history.db");
    let vault = temp.path().join("vault");
    let target = temp.path().join("Downloads");
    std::fs::create_dir(&target).unwrap();
    let Some(short_target) = short_path_name(&target) else {
        eprintln!("8.3 short names are unavailable in this fixture environment");
        return;
    };
    let short_leaf_is_alias = short_target
        .file_name()
        .map(|name| name.to_string_lossy().contains('~'))
        .unwrap_or(false);
    if !short_leaf_is_alias {
        eprintln!("8.3 short names are unavailable in this fixture environment");
        return;
    }

    let (code, error, stdout) = cli_error(
        &secure_delete_args(&short_target, &database, true),
        &[("WCLEANER_BACKUP_VAULT", &vault)],
    );

    assert_eq!(code, 3, "{error}");
    assert_eq!(error["error"]["class"].as_str(), Some("approval_required"));
    assert!(
        error["error"]["message"]
            .as_str()
            .unwrap()
            .contains("--allow-user-data"),
        "{error}"
    );
    assert!(
        !stdout.contains("already_absent"),
        "short-name user-data alias must not become a successful no-op: {stdout}"
    );
}

#[test]
fn unc_redirected_target_is_rejected_before_network_or_filesystem_access() {
    let temp = tempfile::tempdir().unwrap();
    let database = temp.path().join("history.db");
    let vault = temp.path().join("vault");
    let unc_target = Path::new(r"\\wcleaner-invalid.invalid\share\fixture.txt");

    let (code, error, _stdout) = cli_error(
        &secure_delete_args(unc_target, &database, true),
        &[("WCLEANER_BACKUP_VAULT", &vault)],
    );

    assert_eq!(code, 4, "{error}");
    assert_eq!(error["error"]["class"].as_str(), Some("target_invalid"));
    assert!(
        error["error"]["message"]
            .as_str()
            .unwrap()
            .contains("redirected/network"),
        "{error}"
    );
}

#[test]
fn dangling_reparse_target_is_rejected_instead_of_reported_absent() {
    let temp = tempfile::tempdir().unwrap();
    let database = temp.path().join("history.db");
    let vault = temp.path().join("vault");
    let missing_target = temp.path().join("missing-junction-target");
    let junction = temp.path().join("dangling-junction");
    std::fs::create_dir(&missing_target).unwrap();
    wcleaner_windows::create_junction(&junction, &missing_target.display().to_string()).unwrap();
    std::fs::remove_dir(&missing_target).unwrap();

    let (code, error, stdout) = cli_error(
        &secure_delete_args(&junction, &database, true),
        &[("WCLEANER_BACKUP_VAULT", &vault)],
    );

    assert_eq!(code, 4, "{error}");
    assert_eq!(error["error"]["class"].as_str(), Some("target_invalid"));
    assert!(
        error["error"]["message"]
            .as_str()
            .unwrap()
            .contains("link or reparse point"),
        "{error}"
    );
    assert!(
        !stdout.contains("already_absent"),
        "dangling reparse point must not become a successful no-op: {stdout}"
    );
    assert!(
        std::fs::symlink_metadata(&junction).is_ok(),
        "scan-only removal policy unexpectedly removed the fixture link"
    );
}

#[test]
fn reparse_parent_redirect_is_rejected_before_review_or_mutation() {
    let temp = tempfile::tempdir().unwrap();
    let database = temp.path().join("history.db");
    let vault = temp.path().join("vault");
    let real_directory = temp.path().join("real-target-directory");
    let junction = temp.path().join("parent-junction");
    std::fs::create_dir(&real_directory).unwrap();
    let payload = real_directory.join("payload.txt");
    std::fs::write(&payload, b"must survive through redirected parent").unwrap();
    wcleaner_windows::create_junction(&junction, &real_directory.display().to_string()).unwrap();
    let redirected_target = junction.join("payload.txt");

    let (code, error, stdout) = cli_error(
        &secure_delete_args(&redirected_target, &database, true),
        &[("WCLEANER_BACKUP_VAULT", &vault)],
    );

    assert_eq!(code, 4, "{error}");
    assert_eq!(error["error"]["class"].as_str(), Some("target_invalid"));
    assert!(
        error["error"]["message"]
            .as_str()
            .unwrap()
            .contains("redirected/network"),
        "{error}"
    );
    assert!(
        !stdout.contains("already_absent"),
        "redirected target must not become a successful no-op: {stdout}"
    );
    assert_eq!(
        std::fs::read(&payload).unwrap(),
        b"must survive through redirected parent"
    );
}

#[test]
fn unavailable_device_is_rejected_instead_of_reporting_already_absent() {
    let temp = tempfile::tempdir().unwrap();
    let database = temp.path().join("history.db");
    let vault = temp.path().join("vault");
    let letter = unavailable_drive_letter();
    let target = Path::new(&format!("{letter}:\\wcleaner-fixture\\absent.txt")).to_path_buf();

    let (code, error, stdout) = cli_error(
        &secure_delete_args(&target, &database, true),
        &[("WCLEANER_BACKUP_VAULT", &vault)],
    );

    assert_eq!(code, 4, "{error}");
    assert_eq!(error["error"]["class"].as_str(), Some("target_invalid"));
    assert!(
        error["error"]["message"]
            .as_str()
            .unwrap()
            .contains("ambiguous or unavailable"),
        "{error}"
    );
    assert!(
        !stdout.contains("already_absent"),
        "unknown device must not be reported as a successful no-op: {stdout}"
    );
}

#[test]
fn volume_root_is_rejected_before_tree_scan() {
    let temp = tempfile::tempdir().unwrap();
    let database = temp.path().join("history.db");
    let vault = temp.path().join("vault");
    let volume_root = temp
        .path()
        .ancestors()
        .last()
        .unwrap_or_else(|| panic!("tempdir has no volume root"))
        .to_path_buf();

    let (code, error, _stdout) = cli_error(
        &secure_delete_args(&volume_root, &database, true),
        &[("WCLEANER_BACKUP_VAULT", &vault)],
    );

    assert_eq!(code, 4, "{error}");
    assert!(
        error["error"]["message"]
            .as_str()
            .unwrap()
            .contains("volume root"),
        "{error}"
    );
}

#[test]
fn windows_system_root_is_rejected_before_scan_or_mutation() {
    let temp = tempfile::tempdir().unwrap();
    let database = temp.path().join("history.db");
    let vault = temp.path().join("vault");
    let windows_root = std::env::var_os("SystemRoot")
        .map(std::path::PathBuf::from)
        .unwrap_or_else(|| std::path::PathBuf::from(r"C:\Windows"));
    let target = windows_root.join("wcleaner-fixture-must-never-exist.txt");

    let (code, error, _stdout) = cli_error(
        &secure_delete_args(&target, &database, true),
        &[("WCLEANER_BACKUP_VAULT", &vault)],
    );

    assert_eq!(code, 4, "{error}");
    assert!(
        error["error"]["message"]
            .as_str()
            .unwrap()
            .contains("Windows system paths"),
        "{error}"
    );
}

#[test]
fn drive_relative_target_is_rejected_as_ambiguous() {
    let temp = tempfile::tempdir().unwrap();
    let database = temp.path().join("history.db");
    let vault = temp.path().join("vault");
    let drive = temp
        .path()
        .display()
        .to_string()
        .chars()
        .next()
        .filter(|letter| letter.is_ascii_alphabetic())
        .unwrap_or('C');
    let target = Path::new(&format!("{drive}:wcleaner-drive-relative-fixture.txt")).to_path_buf();

    let (code, error, _stdout) = cli_error(
        &secure_delete_args(&target, &database, true),
        &[("WCLEANER_BACKUP_VAULT", &vault)],
    );

    assert_eq!(code, 4, "{error}");
    assert!(
        error["error"]["message"]
            .as_str()
            .unwrap()
            .contains("canonical absolute drive-letter path"),
        "{error}"
    );
}

#[test]
fn dot_segment_target_is_rejected_as_ambiguous_before_access() {
    let temp = tempfile::tempdir().unwrap();
    let database = temp.path().join("history.db");
    let vault = temp.path().join("vault");
    let drive = temp
        .path()
        .display()
        .to_string()
        .chars()
        .next()
        .filter(|letter| letter.is_ascii_alphabetic())
        .unwrap_or('C');
    let target = Path::new(&format!("{drive}:\\.\\wcleaner-dot-segment-fixture.txt")).to_path_buf();

    let (code, error, _stdout) = cli_error(
        &secure_delete_args(&target, &database, true),
        &[("WCLEANER_BACKUP_VAULT", &vault)],
    );

    assert_eq!(code, 4, "{error}");
    assert!(
        error["error"]["message"]
            .as_str()
            .unwrap()
            .contains("without dot segments"),
        "{error}"
    );
}

#[test]
fn resolved_or_reserved_windows_name_syntax_is_rejected_before_access() {
    let temp = tempfile::tempdir().unwrap();
    let database = temp.path().join("history.db");
    let vault = temp.path().join("vault");
    let drive = temp
        .path()
        .display()
        .to_string()
        .chars()
        .next()
        .filter(|letter| letter.is_ascii_alphabetic())
        .unwrap_or('C');
    for suffix in [
        "wcleaner-fixture.txt:secret-stream",
        "wcleaner-trailing.",
        "wcleaner-trailing ",
        "NUL",
    ] {
        let target = Path::new(&format!("{drive}:\\{suffix}")).to_path_buf();
        let (code, error, stdout) = cli_error(
            &secure_delete_args(&target, &database, true),
            &[("WCLEANER_BACKUP_VAULT", &vault)],
        );

        assert_eq!(code, 4, "{suffix}: {error}");
        assert!(
            error["error"]["message"]
                .as_str()
                .unwrap()
                .contains("target path is ambiguous"),
            "{suffix}: {error}"
        );
        assert!(
            !stdout.contains("already_absent"),
            "ambiguous name must not become a successful no-op: {suffix}: {stdout}"
        );
    }
}
