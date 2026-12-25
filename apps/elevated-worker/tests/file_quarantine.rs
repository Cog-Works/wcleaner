#![cfg(windows)]
//! End-to-end file quarantine through the authenticated worker against
//! synthetic temp-dir fixtures. Nothing here recycles or deletes host data.

use std::io::{BufRead, Write};
use std::path::{Path, PathBuf};
use std::process::Command;

#[path = "support/ipc.rs"]
mod ipc;

use wcleaner_backup::SecurityMetadataIo;
use wcleaner_core::{
    AccountScope, Approval, CleanupTarget, Module, OperationPlan, PrivilegedOperation,
    PrivilegedRequest, ScanIntensity::Safe,
};
use wcleaner_windows::WindowsSecurityMetadataIo;

const SECRET: &str = "file-quarantine-secret-0123456789012345678901";

struct Session {
    _worker: ipc::WorkerProcess,
    stream: std::net::TcpStream,
    reader: std::io::BufReader<std::net::TcpStream>,
}

impl Session {
    fn start(temp: &Path, vault: &Path, plan: &OperationPlan) -> Self {
        let secret_path = temp.join("session.secret");
        let worker = ipc::WorkerProcess::spawn(&secret_path, SECRET, vault, &[]);
        let port = ipc::wait_for_port(&secret_path);
        let (stream, reader, ready) = ipc::connect_authenticated(
            port,
            SECRET,
            &plan.id,
            &plan.fingerprint(),
            &plan.requested_by_sid,
        );
        assert!(ready.contains("ready"), "{ready}");
        Self {
            _worker: worker,
            stream,
            reader,
        }
    }

    fn read_line(&mut self) -> String {
        let mut line = String::new();
        self.reader.read_line(&mut line).unwrap();
        line
    }

    fn send(&mut self, request: &PrivilegedRequest) -> serde_json::Value {
        self.stream
            .write_all((serde_json::to_string(request).unwrap() + "\n").as_bytes())
            .unwrap();
        self.stream.flush().unwrap();
        serde_json::from_str(&self.read_line()).unwrap()
    }
}

fn quarantine_plan(target: CleanupTarget) -> OperationPlan {
    OperationPlan {
        id: "op-quarantine".into(),
        module: Module::DesktopUninstall,
        account_scope: AccountScope::Machine,
        scan_intensity: Some(Safe),
        targets: vec![target],
        requested_by_sid: ipc::current_user_sid(),
        created_epoch_seconds: ipc::now_epoch_seconds(),
    }
}

fn request(plan: &OperationPlan, operation: PrivilegedOperation) -> PrivilegedRequest {
    PrivilegedRequest {
        approval: Approval {
            operation_id: plan.id.clone(),
            plan_fingerprint: plan.fingerprint(),
            account_scope: plan.account_scope.clone(),
            granted_by_sid: plan.requested_by_sid.clone(),
            // A session accepts only one approval, so every request in it must
            // carry the same expiry even when the clock ticks between them.
            expires_epoch_seconds: plan.created_epoch_seconds + 300,
        },
        operation,
        executing_user_sid: plan.requested_by_sid.clone(),
        now_epoch_seconds: ipc::now_epoch_seconds(),
        plan: plan.clone(),
    }
}

fn delete_request(plan: &OperationPlan) -> PrivilegedRequest {
    request(
        plan,
        PrivilegedOperation::DeleteApprovedTargets {
            operation_id: plan.id.clone(),
        },
    )
}

fn restore_request(plan: &OperationPlan, backup_id: &str) -> PrivilegedRequest {
    request(
        plan,
        PrivilegedOperation::RestoreQuarantinedFile {
            operation_id: plan.id.clone(),
            backup_id: backup_id.into(),
        },
    )
}

fn run_worker(request: &PrivilegedRequest, vault: &Path) -> serde_json::Value {
    let input = serde_json::to_string(request).unwrap() + "\n";
    let output = ipc::worker_output(&input, vault, &[]);
    let first_line = output
        .lines()
        .next()
        .unwrap_or_else(|| panic!("worker produced no IPC response"));
    serde_json::from_str(first_line)
        .unwrap_or_else(|error| panic!("worker output was not JSON: {error}; output: {output}"))
}

fn file_target(path: &Path) -> CleanupTarget {
    CleanupTarget::File {
        path: path.display().to_string(),
    }
}

fn directory_target(path: &Path) -> CleanupTarget {
    CleanupTarget::Directory {
        path: path.display().to_string(),
    }
}

fn find_string(value: &serde_json::Value, key: &str) -> Option<String> {
    match value {
        serde_json::Value::Object(map) => map
            .get(key)
            .and_then(|found| found.as_str().map(str::to_string))
            .or_else(|| map.values().find_map(|nested| find_string(nested, key))),
        serde_json::Value::Array(items) => items.iter().find_map(|item| find_string(item, key)),
        _ => None,
    }
}

fn status(value: &serde_json::Value) -> &str {
    value["status"].as_str().unwrap_or_default()
}

fn junk_target(path: &Path) -> CleanupTarget {
    let metadata = std::fs::symlink_metadata(path).unwrap();
    let modified = metadata.modified().unwrap();
    CleanupTarget::JunkFile {
        path: path.display().to_string(),
        size_bytes: metadata.len(),
        modified_unix_seconds: modified
            .duration_since(std::time::UNIX_EPOCH)
            .ok()
            .map(|age| age.as_secs()),
    }
}

fn junk_request(plan: &OperationPlan, target: &CleanupTarget) -> PrivilegedRequest {
    let CleanupTarget::JunkFile {
        path,
        size_bytes,
        modified_unix_seconds,
    } = target
    else {
        panic!("not a junk file")
    };
    request(
        plan,
        PrivilegedOperation::DeleteJunkFile {
            operation_id: plan.id.clone(),
            path: path.clone(),
            size_bytes: *size_bytes,
            modified_unix_seconds: *modified_unix_seconds,
        },
    )
}

#[test]
fn junk_worker_deletes_for_good_and_steps_over_files_it_must_not_touch() {
    use std::os::windows::fs::OpenOptionsExt;
    use wcleaner_core::junk::{Refusal, refusal};
    let temp = tempfile::tempdir().unwrap();
    let vault = temp.path().join("vault");
    let [locked, clear, edited, replaced, unreviewed] =
        ["busy", "clear", "edited", "replaced", "unreviewed"]
            .map(|name| temp.path().join(format!("{name}.tmp")));
    for file in [&locked, &clear, &edited, &replaced, &unreviewed] {
        std::fs::write(file, b"fixture contents").unwrap();
    }
    let mut plan = quarantine_plan(junk_target(&locked));
    plan.module = Module::JunkFiles;
    plan.account_scope = AccountScope::CurrentUser;
    plan.targets
        .extend([&clear, &edited, &replaced].map(|path| junk_target(path)));
    let mut session = Session::start(temp.path(), &vault, &plan);

    let held = std::fs::OpenOptions::new()
        .read(true)
        .share_mode(0)
        .open(&locked)
        .unwrap();
    let busy = session.send(&junk_request(&plan, &plan.targets[0]));
    assert_eq!(
        refusal(&plan.id, &plan.targets[0], &busy),
        Some(Refusal::InUse),
        "{busy}"
    );
    drop(held);
    assert_eq!(std::fs::read(&locked).unwrap(), b"fixture contents");

    let gone = session.send(&junk_request(&plan, &plan.targets[1]));
    assert_eq!(status(&gone), "completed", "{gone}");
    assert_eq!(gone["result"]["junk_deletion"]["status"], "deleted");
    assert_eq!(gone["result"]["junk_deletion"]["size_bytes"], 16);
    assert!(!clear.exists());
    let again = session.send(&junk_request(&plan, &plan.targets[1]));
    assert_eq!(again["result"]["junk_deletion"]["status"], "already_absent");

    std::fs::write(&edited, b"newer and longer user contents").unwrap();
    let changed = session.send(&junk_request(&plan, &plan.targets[2]));
    assert_eq!(
        refusal(&plan.id, &plan.targets[2], &changed),
        Some(Refusal::Changed),
        "{changed}"
    );
    assert_eq!(
        std::fs::read(&edited).unwrap(),
        b"newer and longer user contents"
    );

    std::fs::remove_file(&replaced).unwrap();
    std::fs::create_dir(&replaced).unwrap();
    std::fs::write(replaced.join("keep"), b"not reviewed").unwrap();
    let refused = session.send(&junk_request(&plan, &plan.targets[3]));
    assert_eq!(status(&refused), "failed", "{refused}");
    assert_eq!(refusal(&plan.id, &plan.targets[3], &refused), None);
    assert_eq!(
        std::fs::read(replaced.join("keep")).unwrap(),
        b"not reviewed"
    );

    let outside = session.send(&junk_request(&plan, &junk_target(&unreviewed)));
    assert_ne!(status(&outside), "completed", "{outside}");
    assert!(unreviewed.exists());
    assert!(!vault.exists(), "junk files leave no backup behind");
}

fn long_unicode_dir(root: &Path) -> PathBuf {
    let mut dir = root.join("Ünïcødé-日本語-🧹");
    while dir.to_string_lossy().encode_utf16().count() < 320 {
        dir = dir.join("ディレクトリ-répertoire-каталог");
    }
    std::fs::create_dir_all(&dir).unwrap();
    dir
}

fn dacl(sddl: &str) -> &str {
    let start = sddl.find("D:").expect("descriptor has a DACL");
    let end = sddl[start..]
        .find("S:")
        .map_or(sddl.len(), |offset| start + offset);
    &sddl[start..end]
}

#[test]
fn long_unicode_path_and_explicit_acl_round_trip_through_worker() {
    let temp = tempfile::tempdir().unwrap();
    let vault = temp.path().join("vault");
    let source = long_unicode_dir(temp.path()).join("設定-ü.json");
    std::fs::write(&source, "{\"κλειδί\":true}").unwrap();
    let security = WindowsSecurityMetadataIo;
    let original = security.capture_security_descriptor(&source).unwrap();
    let sid = wcleaner_windows::current_user_sid().unwrap();
    let owner_group = &original[..original.find("D:").unwrap()];
    let custom = format!("{owner_group}D:P(A;;FA;;;{sid})(A;;FA;;;SY)(A;;FA;;;BA)(A;;FR;;;WD)");
    security
        .apply_security_descriptor(&source, &custom)
        .unwrap();
    let before = security.capture_security_descriptor(&source).unwrap();
    assert!(dacl(&before).contains(";;;WD)"), "{before}");

    let plan = quarantine_plan(file_target(&source));
    let mut session = Session::start(temp.path(), &vault, &plan);
    let removed = session.send(&delete_request(&plan));
    assert_eq!(status(&removed), "completed", "{removed}");
    assert!(!source.exists());
    let backup_id = find_string(&removed, "file_backup_id").expect("vault backup id");

    let restored = session.send(&restore_request(&plan, &backup_id));
    assert_eq!(status(&restored), "completed", "{restored}");
    assert_eq!(
        std::fs::read_to_string(&source).unwrap(),
        "{\"κλειδί\":true}"
    );
    let after = security.capture_security_descriptor(&source).unwrap();
    assert_eq!(dacl(&after), dacl(&before));
}

#[test]
fn worker_retry_refuses_to_delete_file_changed_since_backup() {
    let temp = tempfile::tempdir().unwrap();
    let vault = temp.path().join("vault");
    let source = long_unicode_dir(temp.path()).join("report.docx");
    std::fs::write(&source, "reviewed").unwrap();
    let plan = quarantine_plan(file_target(&source));
    let mut session = Session::start(temp.path(), &vault, &plan);
    let removed = session.send(&delete_request(&plan));
    let backup_id = find_string(&removed, "file_backup_id").expect("vault backup id");
    let restored = session.send(&restore_request(&plan, &backup_id));
    assert_eq!(status(&restored), "completed", "{restored}");
    std::fs::write(&source, "newer user edit").unwrap();

    let retried = session.send(&delete_request(&plan));

    assert_ne!(status(&retried), "completed", "{retried}");
    assert!(
        retried.to_string().contains("source changed since backup"),
        "{retried}"
    );
    assert_eq!(std::fs::read_to_string(&source).unwrap(), "newer user edit");
}

#[test]
fn worker_never_follows_junction_inside_approved_directory() {
    let temp = tempfile::tempdir().unwrap();
    let vault = temp.path().join("vault");
    let outside = temp.path().join("outside-user-data");
    std::fs::create_dir_all(&outside).unwrap();
    std::fs::write(outside.join("keep.txt"), "must survive").unwrap();
    let source = temp.path().join("Vendor ü");
    std::fs::create_dir_all(&source).unwrap();
    std::fs::write(source.join("leftover.log"), "log").unwrap();
    let junction = Command::new("cmd")
        .args(["/C", "mklink", "/J"])
        .arg(source.join("redirect"))
        .arg(&outside)
        .output()
        .unwrap();
    assert!(junction.status.success(), "{junction:?}");

    let plan = quarantine_plan(directory_target(&source));
    let result = run_worker(&delete_request(&plan), &vault);

    assert_ne!(status(&result), "completed", "{result}");
    assert!(
        result.to_string().contains("links are not quarantined"),
        "{result}"
    );
    assert_eq!(
        std::fs::read_to_string(source.join("leftover.log")).unwrap(),
        "log"
    );
    assert_eq!(
        std::fs::read_to_string(outside.join("keep.txt")).unwrap(),
        "must survive"
    );
}

#[test]
fn worker_leaves_unpreservable_long_path_file_in_place() {
    let temp = tempfile::tempdir().unwrap();
    let vault = temp.path().join("vault");
    let source = long_unicode_dir(temp.path()).join("download.exe");
    std::fs::write(&source, "main stream").unwrap();
    let mut stream = source.as_os_str().to_owned();
    stream.push(":Zone.Identifier");
    std::fs::write(PathBuf::from(&stream), "ZoneId=3").unwrap();

    let plan = quarantine_plan(file_target(&source));
    let result = run_worker(&delete_request(&plan), &vault);

    assert_ne!(status(&result), "completed", "{result}");
    assert!(result.to_string().contains("MAX_PATH"), "{result}");
    assert_eq!(std::fs::read_to_string(&source).unwrap(), "main stream");
    assert_eq!(
        std::fs::read_to_string(PathBuf::from(&stream)).unwrap(),
        "ZoneId=3"
    );
}

#[test]
#[ignore = "moves a synthetic file into the host Recycle Bin; run only on a resettable Windows VM"]
fn worker_recycles_alternate_stream_file_with_verified_receipt() {
    let temp = tempfile::tempdir().unwrap();
    let vault = temp.path().join("vault");
    let source = temp.path().join("wcleaner-recycle-fixture-ü.exe");
    std::fs::write(&source, "main stream").unwrap();
    let mut stream = source.as_os_str().to_owned();
    stream.push(":Zone.Identifier");
    std::fs::write(PathBuf::from(&stream), "ZoneId=3").unwrap();

    let plan = quarantine_plan(file_target(&source));
    let result = run_worker(&delete_request(&plan), &vault);

    assert_eq!(status(&result), "completed", "{result}");
    assert!(!source.exists());
    let recycled = PathBuf::from(find_string(&result, "recycled_path").expect("receipt"));
    assert_eq!(std::fs::read_to_string(&recycled).unwrap(), "main stream");
    assert_eq!(
        find_string(&result, "original_path")
            .unwrap()
            .to_lowercase(),
        source.display().to_string().to_lowercase()
    );
    let mut recycled_stream = recycled.into_os_string();
    recycled_stream.push(":Zone.Identifier");
    assert_eq!(
        std::fs::read_to_string(PathBuf::from(recycled_stream)).unwrap(),
        "ZoneId=3"
    );
}

/// Removes only what this test created, also when an assertion fails.
struct Leftovers {
    folder: PathBuf,
    neighbour: PathBuf,
    key: String,
}

impl Drop for Leftovers {
    fn drop(&mut self) {
        let _ = std::fs::remove_dir_all(&self.folder);
        let _ = std::fs::remove_dir_all(&self.neighbour);
        let _ = windows_registry::CURRENT_USER.remove_tree(&self.key);
    }
}

#[test]
fn worker_removes_reviewed_leftovers_of_a_program_that_is_no_longer_registered() {
    let temp = tempfile::tempdir().unwrap();
    let vault = temp.path().join("vault");
    let name = format!("wcleaner-fixture-gone-{}", std::process::id());
    let local = PathBuf::from(std::env::var_os("LOCALAPPDATA").unwrap());
    let made = Leftovers {
        folder: local.join(&name),
        neighbour: local.join(format!("{name}-neighbour")),
        key: format!(r"Software\{name}"),
    };
    let log = made.folder.join("logs").join("a.log");
    let keep = made.neighbour.join("keep.log");
    for file in [&log, &keep] {
        std::fs::create_dir_all(file.parent().unwrap()).unwrap();
        std::fs::write(file, b"fixture").unwrap();
    }
    let mut permissions = std::fs::metadata(&log).unwrap().permissions();
    permissions.set_readonly(true);
    std::fs::set_permissions(&log, permissions).unwrap();
    // `Group` holds nothing itself. The other two keys have a value.
    for (key, name, value) in [
        (made.key.clone(), "Version", "1"),
        (format!(r"{}\Group\Window", made.key), "Theme", "dark"),
    ] {
        windows_registry::CURRENT_USER
            .create(key)
            .unwrap()
            .set_string(name, value)
            .unwrap();
    }

    let registry = wcleaner_windows::WindowsRegistryBackupIo::default();
    let leftover = |target: CleanupTarget, root: String| CleanupTarget::ReviewedLeftover {
        owner_sha256: "0".repeat(64),
        source: wcleaner_backup::reviewed::preview_uninstalled(&target, &registry).unwrap(),
        uninstalled_root: Some(root),
    };
    let folder = made.folder.display().to_string();
    let mut plan = quarantine_plan(leftover(file_target(&log), folder.clone()));
    plan.account_scope = AccountScope::CurrentUser;
    let key = |below: &str| {
        leftover(
            CleanupTarget::RegistryKey {
                path: format!(r"HKCU\{}{below}", made.key),
                view: wcleaner_core::RegistryView::X64,
            },
            format!(r"HKCU\{}", made.key),
        )
    };
    plan.targets.push(key(r"\Group\Window"));
    // Outside the program's folder, and a root that no single program owns.
    plan.targets.push(leftover(file_target(&keep), folder));
    plan.targets
        .push(leftover(file_target(&keep), local.display().to_string()));
    plan.targets.push(key(r"\Group"));
    plan.targets.push(key(""));

    let installed = wcleaner_windows::discover_desktop_installs_with_evidence().unwrap();
    assert!(installed.is_complete(), "{:?}", installed.issues);
    let mut session = Session::start(temp.path(), &vault, &plan);
    let mut apply = |index| {
        session.send(&request(
            &plan,
            PrivilegedOperation::ApplyReviewedLeftover {
                operation_id: plan.id.clone(),
                index,
            },
        ))
    };
    // The last two are keys that still have subkeys.
    for index in [2, 3, 4, 5] {
        let refused = apply(index);
        assert!(refused["result"]["Skipped"].is_object(), "{refused}");
    }
    assert_eq!(std::fs::read(&keep).unwrap(), b"fixture");

    let keys = [1, 4, 5].map(|index| {
        let key = apply(index);
        assert!(key["result"]["Applied"].is_object(), "{key}");
        find_string(&key, "backup_id").unwrap()
    });
    assert!(
        windows_registry::CURRENT_USER.open(&made.key).is_err(),
        "the program's own key goes too"
    );
    let file = apply(0);
    let backup_id = find_string(&file, "backup_id").unwrap_or_else(|| panic!("{file}"));
    assert!(!made.folder.exists(), "the empty folders go too");
    assert_eq!(std::fs::read(&keep).unwrap(), b"fixture");

    let restored = session.send(&restore_request(&plan, &backup_id));
    assert_eq!(status(&restored), "completed", "{restored}");
    assert_eq!(std::fs::read(&log).unwrap(), b"fixture");
    assert!(std::fs::metadata(&log).unwrap().permissions().readonly());

    // A subkey comes back first, and restoring the key above keeps it.
    for id in [&keys[0], &keys[2]] {
        let restored = session.send(&request(
            &plan,
            PrivilegedOperation::RestoreRegistryKey {
                operation_id: plan.id.clone(),
                backup_id: id.clone(),
            },
        ));
        assert_eq!(status(&restored), "completed", "{restored}");
    }
    for (key, name, value) in [
        (made.key.clone(), "Version", "1"),
        (format!(r"{}\Group\Window", made.key), "Theme", "dark"),
    ] {
        let key = windows_registry::CURRENT_USER.open(key).unwrap();
        assert_eq!(key.get_string(name).unwrap(), value);
    }
}
