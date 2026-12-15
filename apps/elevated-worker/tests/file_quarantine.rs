#![cfg(windows)]
//! End-to-end file quarantine through the authenticated worker against
//! synthetic temp-dir fixtures. Nothing here recycles or deletes host data.

use std::io::{BufRead, Write};
use std::path::{Path, PathBuf};
use std::process::{Command, Stdio};

use wcleaner_backup::SecurityMetadataIo;
use wcleaner_core::{
    AccountScope, Approval, CleanupTarget, Module, OperationPlan, PrivilegedOperation,
    PrivilegedRequest, ScanIntensity::Safe,
};
use wcleaner_windows::WindowsSecurityMetadataIo;

const SECRET: &str = "file-quarantine-secret-0123456789012345678901";

struct Session {
    child: std::process::Child,
    stream: std::net::TcpStream,
    reader: std::io::BufReader<std::net::TcpStream>,
}

impl Session {
    fn start(temp: &Path, vault: &Path, operation_id: &str) -> Self {
        let secret_path = temp.join("session.secret");
        std::fs::write(&secret_path, format!("{SECRET}\n")).unwrap();
        let child = Command::new(env!("CARGO_BIN_EXE_wcleaner-elevated-worker"))
            .env("WCLEANER_BACKUP_VAULT", vault)
            .args(["--ipc", &secret_path.to_string_lossy()])
            .stdout(Stdio::null())
            .stderr(Stdio::null())
            .spawn()
            .unwrap();
        let port = (0..80)
            .find_map(|_| {
                let port = std::fs::read_to_string(&secret_path)
                    .ok()
                    .and_then(|contents| contents.lines().nth(1)?.parse::<u16>().ok());
                if port.is_none() {
                    std::thread::sleep(std::time::Duration::from_millis(25));
                }
                port
            })
            .expect("worker did not publish an IPC port");
        let mut stream =
            std::net::TcpStream::connect((std::net::Ipv4Addr::LOCALHOST, port)).unwrap();
        let hello = wcleaner_core::PrivilegedSessionHello {
            protocol_version: wcleaner_core::PRIVILEGED_IPC_PROTOCOL_VERSION,
            operation_id: operation_id.into(),
            session_secret: SECRET.into(),
        };
        stream
            .write_all((serde_json::to_string(&hello).unwrap() + "\n").as_bytes())
            .unwrap();
        let reader = std::io::BufReader::new(stream.try_clone().unwrap());
        let mut session = Self {
            child,
            stream,
            reader,
        };
        let ready = session.read_line();
        assert!(ready.contains("ready"), "{ready}");
        session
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

impl Drop for Session {
    fn drop(&mut self) {
        let _ = self.child.kill();
        let _ = self.child.wait();
    }
}

fn request(target: CleanupTarget, operation: PrivilegedOperation) -> PrivilegedRequest {
    let plan = OperationPlan {
        id: "op-quarantine".into(),
        module: Module::DesktopUninstall,
        account_scope: AccountScope::Machine,
        scan_intensity: Some(Safe),
        targets: vec![target],
        requested_by_sid: "S-1-5-user".into(),
        created_epoch_seconds: 10,
    };
    PrivilegedRequest {
        approval: Approval {
            operation_id: plan.id.clone(),
            plan_fingerprint: plan.fingerprint(),
            account_scope: plan.account_scope.clone(),
            granted_by_sid: plan.requested_by_sid.clone(),
            expires_epoch_seconds: 100,
        },
        operation,
        executing_user_sid: plan.requested_by_sid.clone(),
        now_epoch_seconds: 20,
        plan,
    }
}

fn delete_request(target: CleanupTarget) -> PrivilegedRequest {
    request(
        target,
        PrivilegedOperation::DeleteApprovedTargets {
            operation_id: "op-quarantine".into(),
        },
    )
}

fn restore_request(target: CleanupTarget, backup_id: &str) -> PrivilegedRequest {
    request(
        target,
        PrivilegedOperation::RestoreQuarantinedFile {
            operation_id: "op-quarantine".into(),
            backup_id: backup_id.into(),
        },
    )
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

    let mut session = Session::start(temp.path(), &vault, "op-quarantine");
    let removed = session.send(&delete_request(file_target(&source)));
    assert_eq!(status(&removed), "completed", "{removed}");
    assert!(!source.exists());
    let backup_id = find_string(&removed, "file_backup_id").expect("vault backup id");

    let restored = session.send(&restore_request(file_target(&source), &backup_id));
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
    let mut session = Session::start(temp.path(), &vault, "op-quarantine");
    let removed = session.send(&delete_request(file_target(&source)));
    let backup_id = find_string(&removed, "file_backup_id").expect("vault backup id");
    let restored = session.send(&restore_request(file_target(&source), &backup_id));
    assert_eq!(status(&restored), "completed", "{restored}");
    std::fs::write(&source, "newer user edit").unwrap();

    let retried = session.send(&delete_request(file_target(&source)));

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

    let mut session = Session::start(temp.path(), &vault, "op-quarantine");
    let result = session.send(&delete_request(directory_target(&source)));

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

    let mut session = Session::start(temp.path(), &vault, "op-quarantine");
    let result = session.send(&delete_request(file_target(&source)));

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

    let mut session = Session::start(temp.path(), &vault, "op-quarantine");
    let result = session.send(&delete_request(file_target(&source)));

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
