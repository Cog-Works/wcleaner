use std::io::Write;
use std::process::{Command, Stdio};
use wcleaner_core::{
    AccountScope, Approval, CleanupTarget, Module, OperationPlan, PrivilegedOperation,
    PrivilegedRequest, ScanIntensity::Safe,
};

fn valid_request() -> PrivilegedRequest {
    let plan = OperationPlan {
        id: "op-1".into(),
        module: Module::DesktopUninstall,
        account_scope: AccountScope::Machine,
        scan_intensity: Some(Safe),
        targets: vec![CleanupTarget::File {
            path: r"C:\Program Files\Fixture\app.exe".into(),
        }],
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
        operation: PrivilegedOperation::DeleteApprovedTargets {
            operation_id: plan.id.clone(),
        },
        executing_user_sid: plan.requested_by_sid.clone(),
        now_epoch_seconds: 20,
        plan,
    }
}

fn worker_output(input: &str) -> String {
    let mut child = Command::new(env!("CARGO_BIN_EXE_wcleaner-elevated-worker"))
        .stdin(Stdio::piped())
        .stdout(Stdio::piped())
        .spawn()
        .unwrap();
    child
        .stdin
        .as_mut()
        .unwrap()
        .write_all(input.as_bytes())
        .unwrap();
    let output = child.wait_with_output().unwrap();
    String::from_utf8(output.stdout).unwrap()
}

#[test]
fn worker_rejects_shell_command_shapes() {
    let output = worker_output(r#"{"operation":"shell","command":"cmd.exe /c whoami"}"#);
    assert!(output.contains(r#""status":"rejected""#), "{output}");
}

#[test]
fn worker_rejects_wrong_user_requests() {
    let mut request = valid_request();
    request.executing_user_sid = "S-1-5-other-user".into();
    let input = serde_json::to_string(&request).unwrap() + "\n";
    let output = worker_output(&input);
    assert!(output.contains(r#""status":"rejected""#), "{output}");
}

#[test]
fn worker_validates_typed_request_shape() {
    let input = serde_json::to_string(&valid_request()).unwrap() + "\n";
    let output = worker_output(&input);
    assert!(output.contains(r#""status":"unsupported""#), "{output}");
    assert!(!output.contains("rejected"), "{output}");
}

fn wait_for_port(secret_path: &std::path::Path) -> u16 {
    for _ in 0..80 {
        if let Ok(contents) = std::fs::read_to_string(secret_path)
            && let Some(port) = contents.lines().nth(1).and_then(|line| line.parse().ok())
        {
            return port;
        }
        std::thread::sleep(std::time::Duration::from_millis(25));
    }
    panic!("worker did not publish an IPC port");
}

fn spawn_ipc_worker(secret_path: &std::path::Path, secret: &str) -> std::process::Child {
    std::fs::write(secret_path, format!("{secret}\n")).unwrap();
    Command::new(env!("CARGO_BIN_EXE_wcleaner-elevated-worker"))
        .args(["--ipc", &secret_path.to_string_lossy()])
        .stdout(Stdio::null())
        .stderr(Stdio::null())
        .spawn()
        .unwrap()
}

fn connect_authenticated(
    port: u16,
    secret: &str,
    operation_id: &str,
) -> (std::net::TcpStream, std::io::BufReader<std::net::TcpStream>) {
    let mut stream = std::net::TcpStream::connect((std::net::Ipv4Addr::LOCALHOST, port)).unwrap();
    let hello = wcleaner_core::PrivilegedSessionHello {
        protocol_version: wcleaner_core::PRIVILEGED_IPC_PROTOCOL_VERSION,
        operation_id: operation_id.into(),
        session_secret: secret.into(),
    };
    stream
        .write_all((serde_json::to_string(&hello).unwrap() + "\n").as_bytes())
        .unwrap();
    stream.flush().unwrap();
    let reader = std::io::BufReader::new(stream.try_clone().unwrap());
    (stream, reader)
}

#[test]
fn ipc_rejects_wrong_session_secret() {
    let temp = tempfile::tempdir().unwrap();
    let secret_path = temp.path().join("session.secret");
    let secret = "correct-secret-012345678901234567890123456789";
    let mut child = spawn_ipc_worker(&secret_path, secret);
    let port = wait_for_port(&secret_path);
    let (mut stream, mut reader) = connect_authenticated(port, "wrong-secret", "op-1");
    let mut line = String::new();
    std::io::BufRead::read_line(&mut reader, &mut line).unwrap();
    assert!(line.contains("rejected"), "{line}");
    stream.flush().unwrap();
    let _ = child.kill();
    let _ = child.wait();
}

#[test]
fn ipc_authenticates_and_binds_one_operation() {
    let temp = tempfile::tempdir().unwrap();
    let secret_path = temp.path().join("session.secret");
    let secret = "correct-secret-012345678901234567890123456789";
    let mut child = spawn_ipc_worker(&secret_path, secret);
    let port = wait_for_port(&secret_path);
    let (mut stream, mut reader) = connect_authenticated(port, secret, "op-1");
    let mut line = String::new();
    std::io::BufRead::read_line(&mut reader, &mut line).unwrap();
    assert!(line.contains("ready"), "{line}");

    let request = valid_request();
    stream
        .write_all((serde_json::to_string(&request).unwrap() + "\n").as_bytes())
        .unwrap();
    stream.flush().unwrap();
    line.clear();
    std::io::BufRead::read_line(&mut reader, &mut line).unwrap();
    assert!(line.contains("unsupported"), "{line}");

    let mut wrong_operation = valid_request();
    wrong_operation.operation = PrivilegedOperation::DeleteApprovedTargets {
        operation_id: "op-other".into(),
    };
    stream
        .write_all((serde_json::to_string(&wrong_operation).unwrap() + "\n").as_bytes())
        .unwrap();
    stream.flush().unwrap();
    line.clear();
    std::io::BufRead::read_line(&mut reader, &mut line).unwrap();
    assert!(
        line.contains("outside this authenticated session"),
        "{line}"
    );

    drop(reader);
    drop(stream);
    let _ = child.kill();
    let _ = child.wait();
}
