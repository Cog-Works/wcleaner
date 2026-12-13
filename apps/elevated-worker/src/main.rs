use anyhow::Context;
use std::io::{BufRead, Write};
use wcleaner_core::PrivilegedOperation;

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
        let response = match serde_json::from_str::<PrivilegedOperation>(&line) {
            Ok(operation) => serde_json::json!({
                "status": "unsupported",
                "operation": operation,
                "detail": "operation execution is not implemented yet"
            }),
            Err(error) => serde_json::json!({
                "status": "rejected",
                "detail": format!("invalid typed operation: {error}")
            }),
        };
        writeln!(stdout, "{response}").context("failed to write worker response")?;
        stdout.flush()?;
    }
    Ok(())
}
