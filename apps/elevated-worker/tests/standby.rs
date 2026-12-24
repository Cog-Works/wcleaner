//! The standby helper starts one checked helper per operation, for the program
//! that started it and nobody else. Nothing here asks for admin rights.
#![cfg(windows)]
#![allow(dead_code)]

#[path = "support/ipc.rs"]
mod ipc;

use std::path::{Path, PathBuf};
use std::process::Command;

fn secret_file(folder: &Path, id: &str, secret: &str) -> PathBuf {
    let path = folder.join(format!("wcleaner-ipc-{id}.secret"));
    std::fs::write(&path, format!("{secret}\n")).unwrap();
    path
}

#[test]
fn one_standby_helper_serves_several_operations_with_the_usual_checks() {
    // The helper must be next to the program that uses it, as when installed.
    let beside = wcleaner_windows::bundled_elevated_worker_path().unwrap();
    std::fs::copy(env!("CARGO_BIN_EXE_wcleaner-elevated-worker"), &beside).unwrap();
    let temp = tempfile::tempdir().unwrap();
    let sid = ipc::current_user_sid();
    let fingerprint = "0".repeat(64);

    for id in ["01", "02"] {
        let secret = id.repeat(32);
        let path = secret_file(temp.path(), id, &secret);
        let worker = wcleaner_windows::launch_worker_from_standby(&path, false).unwrap();
        assert!(worker.is_running());
        let port = ipc::wait_for_port(&path);
        // The secret of another operation does not open this one.
        let used = if id == "02" { "01".repeat(32) } else { secret };
        let (_stream, _reader, answer) =
            ipc::connect_authenticated(port, &used, "op", &fingerprint, &sid);
        let expected = if id == "02" { "rejected" } else { "ready" };
        assert!(answer.contains(expected), "{answer}");
    }

    // Anything that isn't a session file starts nothing.
    let other = temp.path().join("notes.txt");
    std::fs::write(&other, "keep").unwrap();
    assert!(wcleaner_windows::launch_worker_from_standby(&other, false).is_err());
    assert_eq!(std::fs::read_to_string(&other).unwrap(), "keep");
}

#[test]
fn a_standby_helper_without_its_program_ends_at_once() {
    let name = format!(r"\\.\pipe\wcleaner-standby-{}", "0".repeat(32));
    let status = Command::new(env!("CARGO_BIN_EXE_wcleaner-elevated-worker"))
        .args(["--standby", &name])
        .status()
        .unwrap();
    assert!(!status.success());
}
