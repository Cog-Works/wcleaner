use std::path::PathBuf;
use std::process::Command;
use std::time::{SystemTime, UNIX_EPOCH};

use clap::Parser;
use wcleaner_capture::{
    CaptureBuffering, CaptureRecordExclusions, CaptureSession, CaptureSessionConfig,
    CapturedChangeRecord, attach_post_capture_file_hashes, cancel_capture_session_state,
    captured_change_records, captured_change_records_with_exclusions,
};

#[derive(Parser)]
struct Args {
    #[arg(long)]
    root: PathBuf,
    #[arg(long, hide = true)]
    child: bool,
    #[arg(long, hide = true)]
    pause_child: bool,
    #[arg(long, hide = true)]
    signal_root: Option<PathBuf>,
    #[arg(long)]
    cancel_before_stop: bool,
    #[arg(long)]
    pause_resume: bool,
    #[arg(long)]
    monitor_exclusions: bool,
}

fn main() -> Result<(), Box<dyn std::error::Error>> {
    let args = Args::parse();
    if args.child {
        run_child_operations(&args.root)?;
        return Ok(());
    }
    if args.pause_child {
        run_pause_child_operations(
            &args.root,
            &args
                .signal_root
                .clone()
                .ok_or("pause child requires --signal-root")?,
        )?;
        return Ok(());
    }

    std::fs::create_dir_all(&args.root)?;
    let unique = SystemTime::now().duration_since(UNIX_EPOCH)?.as_millis();
    let artifact_root =
        std::env::temp_dir().join(format!("wc-capture-probe-{}-{unique}", std::process::id()));
    let session_name = format!("wcprobe-{}-{unique}", std::process::id());
    let mut config = CaptureSessionConfig::file_system(
        session_name,
        artifact_root.join("capture.etl"),
        artifact_root.join("capture.xml"),
    );
    config.buffering = CaptureBuffering {
        buffer_size_kb: Some(256),
        minimum_buffers: Some(32),
        maximum_buffers: Some(128),
    };
    let mut session = CaptureSession::start(config)?;
    let state_path = session.state_path().to_path_buf();

    if args.pause_resume && args.monitor_exclusions {
        return Err("--pause-resume and --monitor-exclusions are separate probe modes".into());
    }
    if args.pause_resume {
        let mut child = Command::new(std::env::current_exe()?)
            .arg("--root")
            .arg(&args.root)
            .arg("--pause-child")
            .arg("--signal-root")
            .arg(&artifact_root)
            .spawn()?;
        wait_for_probe_file(&artifact_root.join("before-ready"))?;
        session.pause()?;
        session.pause()?;
        std::fs::write(artifact_root.join("pause-now"), b"go")?;
        wait_for_probe_file(&artifact_root.join("during-ready"))?;
        session.resume()?;
        session.resume()?;
        std::fs::write(artifact_root.join("resume-now"), b"go")?;
        let child_status = child.wait()?;
        if !child_status.success() {
            return Err(format!("pause probe child failed with {child_status}").into());
        }
    } else if args.monitor_exclusions {
        let process_excluded_root = args.root.join("process-excluded");
        let path_excluded_root = args.root.join("path-excluded");
        let included_root = args.root.join("included");
        std::fs::create_dir_all(&process_excluded_root)?;
        std::fs::create_dir_all(&path_excluded_root)?;
        std::fs::create_dir_all(&included_root)?;
        let current_exe = std::env::current_exe()?;
        let nested_script = format!(
            "& '{}' --root '{}' --child",
            current_exe.display(),
            process_excluded_root.display()
        );
        let excluded_status = Command::new("powershell")
            .arg("-NoProfile")
            .arg("-Command")
            .arg(&nested_script)
            .status()?;
        if !excluded_status.success() {
            return Err(
                format!("excluded nested probe writer failed with {excluded_status}").into(),
            );
        }
        std::fs::write(
            path_excluded_root.join("probe-path-excluded.txt"),
            b"path-excluded",
        )?;
        let included_status = Command::new(current_exe)
            .arg("--root")
            .arg(&included_root)
            .arg("--child")
            .status()?;
        if !included_status.success() {
            return Err(format!("included probe child failed with {included_status}").into());
        }
    } else {
        let child_status = Command::new(std::env::current_exe()?)
            .arg("--root")
            .arg(&args.root)
            .arg("--child")
            .status()?;
        if !child_status.success() {
            return Err(format!("capture probe child failed with {child_status}").into());
        }
    }
    if args.cancel_before_stop {
        cancel_capture_session_state(&state_path)?;
    }
    let recording = session.stop_and_parse()?;
    let scope = wcleaner_capture::CaptureRecordScope {
        file_root: Some(args.root.clone()),
        registry_root: None,
    };
    let unfiltered_records = captured_change_records(&recording.trace.events, &scope);
    let unfiltered_record_count = unfiltered_records.len();
    let unfiltered_target_paths = unfiltered_records
        .iter()
        .map(record_target_identity)
        .collect::<Vec<_>>();
    let mut records = if args.monitor_exclusions {
        captured_change_records_with_exclusions(
            &recording.trace.events,
            &scope,
            &CaptureRecordExclusions {
                file_roots: vec![args.root.join("path-excluded")],
                process_image_names: vec!["powershell.exe".into()],
                ..CaptureRecordExclusions::default()
            },
        )
    } else {
        captured_change_records(&recording.trace.events, &scope)
    };
    let hashed_records = attach_post_capture_file_hashes(&mut records);
    println!(
        "{}",
        serde_json::json!({
            "artifact_root": artifact_root,
            "completeness": recording.completeness,
            "session_state": recording.session_state,
            "trace_bytes": recording.trace_bytes,
            "paused_events_excluded": recording.paused_events_excluded,
            "event_count": recording.trace.events.len(),
            "record_count": records.len(),
            "unfiltered_record_count": unfiltered_record_count,
            "excluded_records_removed": unfiltered_record_count.saturating_sub(records.len()),
            "hashed_record_count": hashed_records,
            "records": records,
            "unfiltered_target_paths": unfiltered_target_paths,
        })
    );
    Ok(())
}

fn record_target_identity(record: &CapturedChangeRecord) -> Option<&str> {
    match &record.target {
        wcleaner_capture::CapturedTarget::File {
            normalized_path, ..
        } => Some(normalized_path),
        wcleaner_capture::CapturedTarget::RegistryKey {
            normalized_key_path,
            ..
        }
        | wcleaner_capture::CapturedTarget::RegistryValue {
            normalized_key_path,
            ..
        } => Some(normalized_key_path),
    }
}

fn wait_for_probe_file(path: &std::path::Path) -> std::io::Result<()> {
    for _ in 0..200 {
        if path.exists() {
            return Ok(());
        }
        std::thread::sleep(std::time::Duration::from_millis(10));
    }
    Err(std::io::Error::new(
        std::io::ErrorKind::TimedOut,
        format!("timed out waiting for {}", path.display()),
    ))
}

fn run_pause_child_operations(
    root: &std::path::Path,
    signal_root: &std::path::Path,
) -> std::io::Result<()> {
    std::fs::write(root.join("probe-before-pause.txt"), b"before-pause")?;
    std::fs::write(signal_root.join("before-ready"), b"ready")?;
    wait_for_probe_file(&signal_root.join("pause-now"))?;
    std::fs::write(root.join("probe-during-pause.txt"), b"during-pause")?;
    std::fs::write(signal_root.join("during-ready"), b"ready")?;
    wait_for_probe_file(&signal_root.join("resume-now"))?;
    std::fs::write(root.join("probe-after-resume.txt"), b"after-resume")?;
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
