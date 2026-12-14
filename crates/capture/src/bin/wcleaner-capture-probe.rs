use std::path::PathBuf;
use std::process::Command;
use std::time::{SystemTime, UNIX_EPOCH};

use clap::Parser;
use wcleaner_capture::{
    CaptureSession, CaptureSessionConfig, attach_post_capture_file_hashes,
    cancel_capture_session_state, captured_change_records,
};

#[derive(Parser)]
struct Args {
    #[arg(long)]
    root: PathBuf,
    #[arg(long, hide = true)]
    child: bool,
    #[arg(long)]
    cancel_before_stop: bool,
}

fn main() -> Result<(), Box<dyn std::error::Error>> {
    let args = Args::parse();
    if args.child {
        run_child_operations(&args.root)?;
        return Ok(());
    }

    std::fs::create_dir_all(&args.root)?;
    let unique = SystemTime::now().duration_since(UNIX_EPOCH)?.as_millis();
    let artifact_root =
        std::env::temp_dir().join(format!("wc-capture-probe-{}-{unique}", std::process::id()));
    let session_name = format!("wcprobe-{}-{unique}", std::process::id());
    let config = CaptureSessionConfig::file_system(
        session_name,
        artifact_root.join("capture.etl"),
        artifact_root.join("capture.xml"),
    );
    let session = CaptureSession::start(config)?;
    let state_path = session.state_path().to_path_buf();

    let child_status = Command::new(std::env::current_exe()?)
        .arg("--root")
        .arg(&args.root)
        .arg("--child")
        .status()?;
    if !child_status.success() {
        return Err(format!("capture probe child failed with {child_status}").into());
    }
    if args.cancel_before_stop {
        cancel_capture_session_state(&state_path)?;
    }
    let recording = session.stop_and_parse()?;
    let mut records = captured_change_records(
        &recording.trace.events,
        &wcleaner_capture::CaptureRecordScope {
            file_root: Some(args.root),
            registry_root: None,
        },
    );
    let hashed_records = attach_post_capture_file_hashes(&mut records);
    println!(
        "{}",
        serde_json::json!({
            "completeness": recording.completeness,
            "session_state": recording.session_state,
            "trace_bytes": recording.trace_bytes,
            "event_count": recording.trace.events.len(),
            "record_count": records.len(),
            "hashed_record_count": hashed_records,
            "records": records,
        })
    );
    Ok(())
}

fn run_child_operations(root: &std::path::Path) -> std::io::Result<()> {
    let persistent = root.join("probe-persistent.txt");
    std::fs::write(&persistent, b"persistent-post-capture-content")?;
    let created = root.join("probe-created.txt");
    let renamed = root.join("probe-renamed.txt");
    std::fs::write(&created, b"created")?;
    std::fs::write(&created, b"modified")?;
    std::fs::rename(&created, &renamed)?;
    std::fs::remove_file(&renamed)?;
    Ok(())
}
