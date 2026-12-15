use std::ffi::OsStr;
use std::io::{BufRead, BufReader, Write};
use std::net::TcpStream;
use std::path::{Path, PathBuf};
use std::process::{Child, Command, Stdio};
use std::sync::atomic::{AtomicUsize, Ordering};
use wcleaner_core::{PRIVILEGED_IPC_PROTOCOL_VERSION, PrivilegedRequest, PrivilegedSessionHello};

static NEXT_SECRET: AtomicUsize = AtomicUsize::new(0);

pub fn now_epoch_seconds() -> u64 {
    std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .unwrap()
        .as_secs()
}

pub fn current_user_sid() -> String {
    wcleaner_windows::current_user_sid().expect("test requires the current Windows user SID")
}

fn unique_secret_path(vault: &Path) -> PathBuf {
    let sequence = NEXT_SECRET.fetch_add(1, Ordering::Relaxed);
    let nanos = std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .unwrap()
        .as_nanos();
    let parent = vault
        .parent()
        .map(Path::to_path_buf)
        .unwrap_or_else(std::env::temp_dir);
    parent.join(format!(
        "wcleaner-test-ipc-{}-{sequence}-{nanos}.secret",
        std::process::id()
    ))
}

pub fn wait_for_port(secret_path: &Path) -> u16 {
    for _ in 0..200 {
        if let Ok(contents) = std::fs::read_to_string(secret_path)
            && let Some(port) = contents.lines().nth(1).and_then(|line| line.parse().ok())
        {
            return port;
        }
        std::thread::sleep(std::time::Duration::from_millis(25));
    }
    panic!("worker did not publish an IPC port");
}

pub struct WorkerProcess {
    pub child: Child,
}

impl WorkerProcess {
    pub fn spawn(secret_path: &Path, secret: &str, vault: &Path, envs: &[(&str, &OsStr)]) -> Self {
        std::fs::write(secret_path, format!("{secret}\n")).unwrap();
        let mut command = Command::new(env!("CARGO_BIN_EXE_wcleaner-elevated-worker"));
        command
            .env("WCLEANER_BACKUP_VAULT", vault)
            .args(["--ipc", &secret_path.to_string_lossy()])
            .stdout(Stdio::null())
            .stderr(Stdio::null());
        for (name, value) in envs {
            command.env(name, value);
        }
        let child = command.spawn().unwrap();
        Self { child }
    }
}

impl Drop for WorkerProcess {
    fn drop(&mut self) {
        let _ = self.child.kill();
        let _ = self.child.wait();
    }
}

pub fn connect_authenticated(
    port: u16,
    secret: &str,
    operation_id: &str,
    plan_fingerprint: &str,
    requesting_user_sid: &str,
) -> (TcpStream, BufReader<TcpStream>, String) {
    let mut stream = TcpStream::connect((std::net::Ipv4Addr::LOCALHOST, port)).unwrap();
    stream
        .set_read_timeout(Some(std::time::Duration::from_secs(30)))
        .unwrap();
    stream
        .set_write_timeout(Some(std::time::Duration::from_secs(30)))
        .unwrap();
    let hello = PrivilegedSessionHello {
        protocol_version: PRIVILEGED_IPC_PROTOCOL_VERSION,
        operation_id: operation_id.into(),
        plan_fingerprint: plan_fingerprint.into(),
        requesting_user_sid: requesting_user_sid.into(),
        session_secret: secret.into(),
    };
    stream
        .write_all((serde_json::to_string(&hello).unwrap() + "\n").as_bytes())
        .unwrap();
    stream.flush().unwrap();
    let mut reader = BufReader::new(stream.try_clone().unwrap());
    let mut line = String::new();
    reader.read_line(&mut line).unwrap();
    (stream, reader, line)
}

fn request_shape(input: &str) -> Option<PrivilegedRequest> {
    input
        .lines()
        .filter_map(|line| serde_json::from_str::<PrivilegedRequest>(line).ok())
        .next()
}

pub fn worker_output(input: &str, vault: &Path, envs: &[(&str, &OsStr)]) -> String {
    let request = request_shape(input);
    let operation_id = request
        .as_ref()
        .map(|request| request.plan.id.clone())
        .unwrap_or_else(|| "op-malformed-input".into());
    let plan_fingerprint = request
        .as_ref()
        .map(|request| request.plan.fingerprint())
        .unwrap_or_else(|| "0".repeat(64));
    let secret_path = unique_secret_path(vault);
    let sequence = NEXT_SECRET.fetch_add(1, Ordering::Relaxed);
    let secret = format!("wcleaner-test-session-secret-{sequence:032x}");
    let mut worker = WorkerProcess::spawn(&secret_path, &secret, vault, envs);
    let port = wait_for_port(&secret_path);
    let (mut stream, mut reader, hello_response) = connect_authenticated(
        port,
        &secret,
        &operation_id,
        &plan_fingerprint,
        &current_user_sid(),
    );
    assert!(
        hello_response.contains("ready"),
        "worker test session did not authenticate: {hello_response}"
    );

    let mut output = String::new();
    for line in input.lines().filter(|line| !line.trim().is_empty()) {
        stream.write_all(line.as_bytes()).unwrap();
        stream.write_all(b"\n").unwrap();
        stream.flush().unwrap();
        let mut response = String::new();
        reader.read_line(&mut response).unwrap();
        output.push_str(&response);
    }
    drop(reader);
    drop(stream);
    let _ = worker.child.wait();
    output
}
