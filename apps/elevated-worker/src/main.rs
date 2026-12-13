use anyhow::Context;
use std::io::{BufRead, BufReader, Write};
use std::net::TcpListener;
use wcleaner_core::{
    PRIVILEGED_IPC_PROTOCOL_VERSION, PrivilegedOperation, PrivilegedRequest,
    PrivilegedSessionHello, validate_privileged_request,
};

fn execute_typed_operation(request: &PrivilegedRequest) -> serde_json::Value {
    match &request.operation {
        PrivilegedOperation::CreateRestorePoint { operation_id } => {
            match wcleaner_windows::create_uninstall_restore_point(&format!(
                "WCleaner operation {operation_id}"
            )) {
                Ok(receipt) => serde_json::json!({
                    "status": "completed",
                    "operation": request.operation,
                    "restore_point": {
                        "sequence_number": receipt.sequence_number,
                        "begin_status": receipt.begin_status,
                        "end_status": receipt.end_status,
                        "verified_enumerated": false
                    }
                }),
                Err(error) => serde_json::json!({
                    "status": "failed",
                    "operation": request.operation,
                    "detail": error.to_string()
                }),
            }
        }
        _ => serde_json::json!({
            "status": "unsupported",
            "operation": request.operation,
            "detail": "operation execution is not implemented yet"
        }),
    }
}

fn response_for_line(line: &str, bound_operation_id: Option<&str>) -> serde_json::Value {
    match serde_json::from_str::<PrivilegedRequest>(line) {
        Ok(request) => {
            if bound_operation_id
                .is_some_and(|operation_id| operation_id != request.operation.operation_id())
            {
                return serde_json::json!({
                    "status": "rejected",
                    "detail": "privileged operation is outside this authenticated session"
                });
            }
            match validate_privileged_request(&request) {
                Ok(()) => execute_typed_operation(&request),
                Err(error) => serde_json::json!({
                    "status": "rejected",
                    "detail": format!("privileged request failed validation: {error:?}")
                }),
            }
        }
        Err(error) => serde_json::json!({
            "status": "rejected",
            "detail": format!("invalid typed privileged request: {error}")
        }),
    }
}

fn serve_stdio() -> anyhow::Result<()> {
    // The worker intentionally accepts only typed operations. There is no
    // shell command, script path, or argument-list representation here.
    let stdin = std::io::stdin();
    let mut stdout = std::io::stdout().lock();
    for line in stdin.lock().lines() {
        let line = line?;
        if line.trim().is_empty() {
            continue;
        }
        let response = response_for_line(&line, None);
        writeln!(stdout, "{response}").context("failed to write worker response")?;
        stdout.flush()?;
    }
    Ok(())
}

fn serve_authenticated_ipc(secret_path: &std::path::Path) -> anyhow::Result<()> {
    let secret_contents =
        std::fs::read_to_string(secret_path).context("failed to read IPC secret")?;
    let expected_secret = secret_contents
        .lines()
        .next()
        .unwrap_or_default()
        .trim()
        .to_string();
    if expected_secret.len() < 32 {
        anyhow::bail!("IPC secret is absent or too short");
    }

    let listener = TcpListener::bind((std::net::Ipv4Addr::LOCALHOST, 0))
        .context("failed to bind loopback IPC listener")?;
    let port = listener.local_addr()?.port();
    std::fs::write(secret_path, format!("{expected_secret}\n{port}\n"))
        .context("failed to publish IPC port")?;

    listener
        .set_nonblocking(true)
        .context("failed to configure IPC listener")?;
    let accept_deadline = std::time::Instant::now() + std::time::Duration::from_secs(60);
    let (stream, peer) = loop {
        match listener.accept() {
            Ok(accepted) => break accepted,
            Err(error) if error.kind() == std::io::ErrorKind::WouldBlock => {
                if std::time::Instant::now() >= accept_deadline {
                    anyhow::bail!("timed out waiting for IPC client");
                }
                std::thread::sleep(std::time::Duration::from_millis(25));
            }
            Err(error) => return Err(error).context("failed to accept loopback IPC client"),
        }
    };
    stream
        .set_nonblocking(false)
        .context("failed to configure IPC stream")?;
    stream
        .set_read_timeout(Some(std::time::Duration::from_secs(120)))
        .context("failed to configure IPC read timeout")?;
    if !peer.ip().is_loopback() {
        anyhow::bail!("IPC client was not loopback");
    }
    let mut writer = stream.try_clone()?;
    let mut reader = BufReader::new(stream);
    let mut hello_line = String::new();
    reader
        .read_line(&mut hello_line)
        .context("failed to read IPC session hello")?;
    let hello = serde_json::from_str::<PrivilegedSessionHello>(&hello_line);
    let authenticated = match hello {
        Ok(hello) => {
            hello.protocol_version == PRIVILEGED_IPC_PROTOCOL_VERSION
                && !hello.operation_id.is_empty()
                && hello.session_secret == expected_secret
        }
        Err(_) => false,
    };
    if !authenticated {
        writeln!(
            writer,
            "{}",
            serde_json::json!({"status":"rejected","detail":"IPC session authentication failed"})
        )?;
        writer.flush()?;
        anyhow::bail!("IPC session authentication failed");
    }
    let operation_id = serde_json::from_str::<PrivilegedSessionHello>(&hello_line)
        .map(|hello| hello.operation_id)
        .unwrap_or_default();
    writeln!(writer, "{}", serde_json::json!({"status":"ready"}))?;
    writer.flush()?;
    let _ = std::fs::remove_file(secret_path);

    for line in reader.lines() {
        let line = line?;
        if line.trim().is_empty() {
            continue;
        }
        let response = response_for_line(&line, Some(&operation_id));
        writeln!(writer, "{response}")?;
        writer.flush()?;
    }
    Ok(())
}

fn main() -> anyhow::Result<()> {
    tracing_subscriber::fmt()
        .with_env_filter(tracing_subscriber::EnvFilter::from_default_env())
        .init();
    let args = std::env::args().collect::<Vec<_>>();
    if args.len() == 3 && args[1] == "--ipc" {
        return serve_authenticated_ipc(std::path::Path::new(&args[2]));
    }
    if args.len() == 1 {
        return serve_stdio();
    }
    anyhow::bail!("usage: wcleaner-elevated-worker [--ipc SECRET_FILE]");
}
