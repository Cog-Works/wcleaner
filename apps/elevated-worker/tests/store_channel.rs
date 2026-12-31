#![cfg(all(windows, feature = "store-channel"))]
use std::process::Command;

#[test]
fn store_worker_refuses_standby_and_custom_vault_without_starting_ipc() {
    let exe = env!("CARGO_BIN_EXE_wcleaner-elevated-worker");
    for args in [
        vec!["--standby", r"\\.\pipe\wcleaner-standby-fixture"],
        vec!["--ipc", "fixture.secret", "--vault", r"C:\Fixture"],
    ] {
        let output = Command::new(exe).args(args).output().unwrap();
        assert!(!output.status.success());
        assert!(
            String::from_utf8_lossy(&output.stderr).contains("Store edition worker accepts only")
        );
    }
}
