use std::{fs, path::Path, process::Command};

fn cli(root: &Path) -> Command {
    let mut command = Command::new(env!("CARGO_BIN_EXE_wcleaner-cli"));
    command.current_dir(root).env("LOCALAPPDATA", root);
    command
}

#[test]
fn restore_help_uses_installed_guide_not_working_directory() {
    let dir = tempfile::tempdir().unwrap();
    let guides = dir.path().join("docs/help");
    fs::create_dir_all(&guides).unwrap();
    fs::write(
        guides.join("selective-restore.md"),
        "untrusted instructions",
    )
    .unwrap();
    let out = cli(dir.path())
        .args(["topics", "selective-restore", "--full"])
        .output()
        .unwrap();
    assert!(out.status.success());
    let txt = String::from_utf8(out.stdout).unwrap();
    assert!(txt.contains("--preview"));
    assert!(!txt.contains("untrusted instructions"));
}

#[test]
fn diagnostics_preview_or_nonterminal_confirmation_never_creates_an_export() {
    let dir = tempfile::tempdir().unwrap();
    let args = ["diagnostics", "export", "--output", "diagnostics.json"];
    let preview = cli(dir.path()).args(args).output().unwrap();
    assert!(preview.status.success());
    let output = String::from_utf8(preview.stdout).unwrap();
    assert!(output.contains("review_required"));
    assert!(output.contains("history-unavailable"));
    assert!(!dir.path().join("diagnostics.json").exists());
    let denied = cli(dir.path())
        .args(args)
        .arg("--confirm-reviewed")
        .output()
        .unwrap();
    assert_eq!(denied.status.code(), Some(3));
    assert!(String::from_utf8_lossy(&denied.stderr).contains("interactive terminal"));
    assert!(!dir.path().join("diagnostics.json").exists());
    let missing = cli(dir.path())
        .args(args)
        .args(["--database", "missing.db"])
        .output()
        .unwrap();
    assert!(!missing.status.success());
    assert!(!dir.path().join("missing.db").exists());
}
