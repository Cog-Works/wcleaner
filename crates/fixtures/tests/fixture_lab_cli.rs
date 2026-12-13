use std::process::Command;

#[test]
fn reset_accepts_a_marked_relative_lab_path() {
    let temp = tempfile::tempdir().expect("tempdir");
    let work = temp.path().join("work");
    std::fs::create_dir_all(&work).expect("work directory");
    let exe = env!("CARGO_BIN_EXE_wcleaner-fixture-lab");

    let create = Command::new(exe)
        .current_dir(&work)
        .args(["create", "fixtures/lab"])
        .output()
        .expect("run create");
    assert!(
        create.status.success(),
        "create failed: {}",
        String::from_utf8_lossy(&create.stderr)
    );

    let payload = work.join("fixtures/lab/ProgramFiles/WCleanerFixtureMsi/data/machine-config.ini");
    std::fs::remove_file(&payload).expect("remove fixture payload");

    let reset = Command::new(exe)
        .current_dir(&work)
        .args(["reset", "fixtures/lab"])
        .output()
        .expect("run reset");
    assert!(
        reset.status.success(),
        "reset failed: {}",
        String::from_utf8_lossy(&reset.stderr)
    );
    assert!(payload.is_file());
}
