use anyhow::Context;
use std::io::{BufRead, Write};
use wcleaner_core::{PrivilegedOperation, PrivilegedRequest, validate_privileged_request};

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

fn main() -> anyhow::Result<()> {
    tracing_subscriber::fmt()
        .with_env_filter(tracing_subscriber::EnvFilter::from_default_env())
        .init();

    // The worker intentionally accepts only typed operations. There is no
    // shell command, script path, or argument-list representation here.
    let stdin = std::io::stdin();
    let mut stdout = std::io::stdout().lock();
    for line in stdin.lock().lines() {
        let line = line?;
        if line.trim().is_empty() {
            continue;
        }
        let response = match serde_json::from_str::<PrivilegedRequest>(&line) {
            Ok(request) => match validate_privileged_request(&request) {
                Ok(()) => execute_typed_operation(&request),
                Err(error) => serde_json::json!({
                    "status": "rejected",
                    "detail": format!("privileged request failed validation: {error:?}")
                }),
            },
            Err(error) => serde_json::json!({
                "status": "rejected",
                "detail": format!("invalid typed privileged request: {error}")
            }),
        };
        writeln!(stdout, "{response}").context("failed to write worker response")?;
        stdout.flush()?;
    }
    Ok(())
}
