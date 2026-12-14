use std::path::PathBuf;
use std::process::Command;
use std::time::{SystemTime, UNIX_EPOCH};

use clap::Parser;
use wcleaner_capture::{
    CaptureProvider, CaptureRecordConversionOptions, CaptureRecordExclusions,
    CaptureRecordProcessScope, CaptureSession, CaptureSessionConfig, CapturedChangeRecord,
    attach_post_capture_file_hashes, cancel_capture_session_state, capture_session_state_path,
    captured_change_records_with_options, captured_process_instances,
    inspect_capture_session_state, reconcile_interrupted_capture_session,
};

#[derive(Parser)]
struct Args {
    #[arg(long)]
    root: PathBuf,
    #[arg(long, hide = true)]
    child: bool,
    #[arg(long, hide = true)]
    spawn_child: bool,
    #[arg(long, hide = true)]
    noise_child: bool,
    #[arg(long, hide = true)]
    pause_child: bool,
    #[arg(long, hide = true)]
    signal_root: Option<PathBuf>,
    #[arg(long)]
    cancel_before_stop: bool,
    #[arg(long)]
    maximum_etl_bytes: Option<u64>,
    #[arg(long)]
    maximum_conversion_working_set_bytes: Option<u64>,
    #[arg(long)]
    maximum_conversion_milliseconds: Option<u64>,
    #[arg(long)]
    maximum_xml_bytes: Option<u64>,
    #[arg(long)]
    pause_resume: bool,
    #[arg(long)]
    monitor_exclusions: bool,
    #[arg(long)]
    process_scope: bool,
    #[arg(long)]
    registry: bool,
    #[arg(long)]
    hardlink: bool,
    #[arg(long)]
    preopen_registry: bool,
    #[arg(long)]
    external_registry: bool,
    #[arg(long)]
    external_registry_root: Option<String>,
    #[arg(long, hide = true)]
    detached_volume_wait: bool,
    #[arg(long, hide = true)]
    late_volume_wait: bool,
    #[arg(long, hide = true)]
    transient_volume_wait: bool,
    #[arg(long, hide = true)]
    interrupted_recovery: bool,
    #[arg(long, hide = true)]
    interrupted_victim: bool,
    #[arg(long, hide = true)]
    victim_session_name: Option<String>,
}

fn main() -> Result<(), Box<dyn std::error::Error>> {
    let args = Args::parse();
    if args.child {
        run_child_operations(&args.root)?;
        return Ok(());
    }
    if args.spawn_child {
        let child_status = Command::new(std::env::current_exe()?)
            .arg("--root")
            .arg(&args.root)
            .arg("--child")
            .status()?;
        if !child_status.success() {
            return Err(format!("spawned probe child failed with {child_status}").into());
        }
        return Ok(());
    }
    if args.noise_child {
        run_noise_child_operations(&args.root)?;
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
    if args.interrupted_victim {
        run_interrupted_victim(
            &args.root,
            &args
                .victim_session_name
                .clone()
                .ok_or("interrupted victim requires --victim-session-name")?,
        )?;
        return Ok(());
    }
    if args.detached_volume_wait {
        run_detached_volume_probe(
            &args.root,
            &args
                .signal_root
                .clone()
                .ok_or("detached-volume probe requires --signal-root")?,
        )?;
        return Ok(());
    }
    if args.late_volume_wait {
        run_late_volume_probe(
            &args.root,
            &args
                .signal_root
                .clone()
                .ok_or("late-volume probe requires --signal-root")?,
        )?;
        return Ok(());
    }
    if args.transient_volume_wait {
        run_transient_volume_probe(
            &args.root,
            &args
                .signal_root
                .clone()
                .ok_or("transient-volume probe requires --signal-root")?,
        )?;
        return Ok(());
    }
    if args.interrupted_recovery {
        run_interrupted_recovery_probe(&args.root)?;
        return Ok(());
    }
    if args.preopen_registry {
        run_preopen_registry_probe(&args.root)?;
        return Ok(());
    }
    if args.external_registry {
        run_external_registry_probe(
            &args.root,
            &args
                .external_registry_root
                .clone()
                .ok_or("external registry probe requires --external-registry-root")?,
            args.maximum_xml_bytes,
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
    if let Some(maximum_etl_bytes) = args.maximum_etl_bytes {
        config.resource_limits.maximum_etl_bytes = maximum_etl_bytes;
    }
    if let Some(maximum_working_set_bytes) = args.maximum_conversion_working_set_bytes {
        config.resource_limits.maximum_conversion_working_set_bytes = maximum_working_set_bytes;
    }
    if let Some(maximum_conversion_milliseconds) = args.maximum_conversion_milliseconds {
        config.resource_limits.maximum_conversion_milliseconds = maximum_conversion_milliseconds;
    }
    if let Some(maximum_xml_bytes) = args.maximum_xml_bytes {
        config.resource_limits.maximum_xml_bytes = maximum_xml_bytes;
    }
    if args.registry {
        config.providers.push(CaptureProvider::Registry);
    }
    let registry_root = args.registry.then(|| {
        format!(
            r"HKCU\Software\WCleanerCaptureProbe\{}-{unique}",
            std::process::id()
        )
    });
    let mut session = CaptureSession::start(config)?;
    let state_path = session.state_path().to_path_buf();

    if [
        args.pause_resume,
        args.monitor_exclusions,
        args.process_scope,
        args.registry,
        args.hardlink,
    ]
    .into_iter()
    .filter(|enabled| *enabled)
    .count()
        > 1
    {
        return Err("probe modes are mutually exclusive".into());
    }
    let mut process_scope_root_pid = None;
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
    } else if args.hardlink {
        run_hardlink_operations(&args.root)?;
    } else if args.registry {
        run_registry_operations(
            registry_root
                .as_deref()
                .ok_or("registry mode missing registry root")?,
        )?;
    } else if args.process_scope {
        let process_scope_root = args.root.join("process-scope");
        let outside_root = args.root.join("outside-scope");
        std::fs::create_dir_all(&process_scope_root)?;
        std::fs::create_dir_all(&outside_root)?;
        let current_exe = std::env::current_exe()?;
        let nested_script = format!(
            "& '{}' --root '{}' --spawn-child",
            current_exe.display(),
            process_scope_root.display()
        );
        let mut noise_child = Command::new(&current_exe)
            .arg("--root")
            .arg(&outside_root)
            .arg("--noise-child")
            .spawn()?;
        let mut powershell = Command::new("powershell")
            .arg("-NoProfile")
            .arg("-Command")
            .arg(&nested_script)
            .spawn()?;
        process_scope_root_pid = Some(powershell.id());
        let scoped_status = powershell.wait()?;
        if !scoped_status.success() {
            return Err(format!("process-scope probe writer failed with {scoped_status}").into());
        }
        let noise_status = noise_child.wait()?;
        if !noise_status.success() {
            return Err(format!("concurrent noise writer failed with {noise_status}").into());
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
        registry_root: registry_root.clone(),
    };
    let conversion_options = recording.record_conversion_options();
    let unfiltered_records =
        captured_change_records_with_options(&recording.trace.events, &scope, &conversion_options)
            .records;
    let unfiltered_record_count = unfiltered_records.len();
    let unfiltered_target_paths = unfiltered_records
        .iter()
        .map(record_target_identity)
        .collect::<Vec<_>>();
    let mut process_scope_tree = None;
    let mut process_scope_root_only = None;
    let unresolved_file_mutation_events: usize;
    let unresolved_registry_mutation_events: usize;
    let mut records = if args.monitor_exclusions {
        let conversion = captured_change_records_with_options(
            &recording.trace.events,
            &scope,
            &CaptureRecordConversionOptions {
                exclusions: CaptureRecordExclusions {
                    file_roots: vec![args.root.join("path-excluded")],
                    process_image_names: vec!["powershell.exe".into()],
                    ..CaptureRecordExclusions::default()
                },
                ..conversion_options.clone()
            },
        );
        unresolved_file_mutation_events = conversion.unresolved_file_mutation_events;
        unresolved_registry_mutation_events = conversion.unresolved_registry_mutation_events;
        conversion.records
    } else if args.process_scope {
        let root_process_id = process_scope_root_pid.ok_or("missing process-scope root pid")?;
        let tree_conversion = captured_change_records_with_options(
            &recording.trace.events,
            &scope,
            &CaptureRecordConversionOptions {
                process_scope: Some(CaptureRecordProcessScope {
                    root_process_id,
                    include_descendants: true,
                }),
                ..conversion_options.clone()
            },
        );
        let root_only_conversion = captured_change_records_with_options(
            &recording.trace.events,
            &scope,
            &CaptureRecordConversionOptions {
                process_scope: Some(CaptureRecordProcessScope {
                    root_process_id,
                    include_descendants: false,
                }),
                ..conversion_options.clone()
            },
        );
        process_scope_root_only = Some((
            root_only_conversion.records.len(),
            root_only_conversion.process_scope_excluded_records,
            root_only_conversion.process_scope,
        ));
        let record_count = tree_conversion.records.len();
        let excluded_count = tree_conversion.process_scope_excluded_records;
        let report = tree_conversion.process_scope;
        process_scope_tree = Some((record_count, excluded_count, report));
        unresolved_file_mutation_events = tree_conversion.unresolved_file_mutation_events;
        unresolved_registry_mutation_events = tree_conversion.unresolved_registry_mutation_events;
        tree_conversion.records
    } else {
        let conversion = captured_change_records_with_options(
            &recording.trace.events,
            &scope,
            &conversion_options,
        );
        unresolved_file_mutation_events = conversion.unresolved_file_mutation_events;
        unresolved_registry_mutation_events = conversion.unresolved_registry_mutation_events;
        conversion.records
    };
    let hashed_records = attach_post_capture_file_hashes(&mut records);
    let process_instances = captured_process_instances(&recording.trace.events);
    let process_instances_with_image = process_instances
        .iter()
        .filter(|instance| instance.image_identity.is_some())
        .count();
    let process_instances_with_token_evidence = process_instances
        .iter()
        .filter(|instance| {
            instance.process_token_elevation_type.is_some()
                || instance.process_token_is_elevated.is_some()
        })
        .count();
    println!(
        "{}",
        serde_json::json!({
            "artifact_root": artifact_root,
            "registry_root": registry_root,
            "completeness": recording.completeness,
            "session_state": recording.session_state,
            "trace_bytes": recording.trace_bytes,
            "paused_events_excluded": recording.paused_events_excluded,
            "event_count": recording.trace.events.len(),
            "volume_device_count": recording.volume_device_map.len(),
            "volume_device_conflicts": recording.volume_device_map_conflicts,
            "process_instance_count": process_instances.len(),
            "process_instances_with_image": process_instances_with_image,
            "process_instances_with_token_evidence": process_instances_with_token_evidence,
            "record_count": records.len(),
            "unfiltered_record_count": unfiltered_record_count,
            "excluded_records_removed": unfiltered_record_count.saturating_sub(records.len()),
            "hashed_record_count": hashed_records,
            "unresolved_file_mutation_events": unresolved_file_mutation_events,
            "unresolved_registry_mutation_events": unresolved_registry_mutation_events,
            "process_scope_tree": process_scope_tree,
            "process_scope_root_only": process_scope_root_only,
            "records": records,
            "unfiltered_target_paths": unfiltered_target_paths,
        })
    );
    Ok(())
}

fn run_detached_volume_probe(
    root: &std::path::Path,
    signal_root: &std::path::Path,
) -> Result<(), Box<dyn std::error::Error>> {
    std::fs::create_dir_all(root)?;
    std::fs::create_dir_all(signal_root)?;
    let unique = SystemTime::now().duration_since(UNIX_EPOCH)?.as_millis();
    let artifact_root =
        std::env::temp_dir().join(format!("wc-detached-probe-{}-{unique}", std::process::id()));
    let session_name = format!("wcdet-{}-{unique}", std::process::id());
    let config = CaptureSessionConfig::file_system(
        session_name,
        artifact_root.join("capture.etl"),
        artifact_root.join("capture.xml"),
    );
    let mut session = CaptureSession::start(config)?;
    run_child_operations(root)?;
    session.pause()?;
    std::fs::write(signal_root.join("capture-paused"), b"ready")?;
    wait_for_probe_file(&signal_root.join("volume-detached"))?;
    let recording = session.stop_and_parse()?;
    let scope = wcleaner_capture::CaptureRecordScope {
        file_root: Some(root.to_path_buf()),
        registry_root: None,
    };
    let conversion = captured_change_records_with_options(
        &recording.trace.events,
        &scope,
        &recording.record_conversion_options(),
    );
    println!(
        "{}",
        serde_json::json!({
            "artifact_root": artifact_root,
            "completeness": recording.completeness,
            "event_count": recording.trace.events.len(),
            "volume_device_count": recording.volume_device_map.len(),
            "volume_device_conflicts": recording.volume_device_map_conflicts,
            "record_count": conversion.records.len(),
            "unresolved_file_mutation_events": conversion.unresolved_file_mutation_events,
            "unresolved_registry_mutation_events": conversion.unresolved_registry_mutation_events,
            "records": conversion.records,
        })
    );
    Ok(())
}

fn run_late_volume_probe(
    root: &std::path::Path,
    signal_root: &std::path::Path,
) -> Result<(), Box<dyn std::error::Error>> {
    std::fs::create_dir_all(root)?;
    std::fs::create_dir_all(signal_root)?;
    let unique = SystemTime::now().duration_since(UNIX_EPOCH)?.as_millis();
    let artifact_root =
        std::env::temp_dir().join(format!("wc-late-probe-{}-{unique}", std::process::id()));
    let session_name = format!("wclate-{}-{unique}", std::process::id());
    let config = CaptureSessionConfig::file_system(
        session_name,
        artifact_root.join("capture.etl"),
        artifact_root.join("capture.xml"),
    );
    let session = CaptureSession::start(config)?;
    std::fs::write(signal_root.join("capture-started"), b"ready")?;
    wait_for_probe_file(&signal_root.join("volume-mounted"))?;
    run_child_operations(root)?;
    let recording = session.stop_and_parse()?;
    let scope = wcleaner_capture::CaptureRecordScope {
        file_root: Some(root.to_path_buf()),
        registry_root: None,
    };
    let conversion = captured_change_records_with_options(
        &recording.trace.events,
        &scope,
        &recording.record_conversion_options(),
    );
    println!(
        "{}",
        serde_json::json!({
            "artifact_root": artifact_root,
            "completeness": recording.completeness,
            "event_count": recording.trace.events.len(),
            "volume_device_count": recording.volume_device_map.len(),
            "volume_device_conflicts": recording.volume_device_map_conflicts,
            "record_count": conversion.records.len(),
            "unresolved_file_mutation_events": conversion.unresolved_file_mutation_events,
            "unresolved_registry_mutation_events": conversion.unresolved_registry_mutation_events,
            "records": conversion.records,
        })
    );
    Ok(())
}

fn run_transient_volume_probe(
    root: &std::path::Path,
    signal_root: &std::path::Path,
) -> Result<(), Box<dyn std::error::Error>> {
    std::fs::create_dir_all(root)?;
    std::fs::create_dir_all(signal_root)?;
    let unique = SystemTime::now().duration_since(UNIX_EPOCH)?.as_millis();
    let artifact_root = std::env::temp_dir().join(format!(
        "wc-transient-probe-{}-{unique}",
        std::process::id()
    ));
    let session_name = format!("wctransient-{}-{unique}", std::process::id());
    let config = CaptureSessionConfig::file_system(
        session_name,
        artifact_root.join("capture.etl"),
        artifact_root.join("capture.xml"),
    );
    let session = CaptureSession::start(config)?;
    std::fs::write(signal_root.join("capture-started"), b"ready")?;
    wait_for_probe_file(&signal_root.join("volume-mounted"))?;
    run_child_operations(root)?;
    std::fs::write(signal_root.join("operations-complete"), b"ready")?;
    wait_for_probe_file(&signal_root.join("volume-detached"))?;
    let recording = session.stop_and_parse()?;
    let scope = wcleaner_capture::CaptureRecordScope {
        file_root: Some(root.to_path_buf()),
        registry_root: None,
    };
    let conversion = captured_change_records_with_options(
        &recording.trace.events,
        &scope,
        &recording.record_conversion_options(),
    );
    println!(
        "{}",
        serde_json::json!({
            "artifact_root": artifact_root,
            "completeness": recording.completeness,
            "event_count": recording.trace.events.len(),
            "volume_device_count": recording.volume_device_map.len(),
            "volume_device_conflicts": recording.volume_device_map_conflicts,
            "record_count": conversion.records.len(),
            "unresolved_file_mutation_events": conversion.unresolved_file_mutation_events,
            "unresolved_registry_mutation_events": conversion.unresolved_registry_mutation_events,
            "records": conversion.records,
        })
    );
    Ok(())
}

fn run_external_registry_probe(
    root: &std::path::Path,
    registry_root: &str,
    maximum_xml_bytes: Option<u64>,
) -> Result<(), Box<dyn std::error::Error>> {
    std::fs::create_dir_all(root)?;
    let unique = SystemTime::now().duration_since(UNIX_EPOCH)?.as_millis();
    let artifact_root = root.to_path_buf();
    let ready_path = artifact_root.join("capture-ready");
    let done_path = artifact_root.join("external-done");
    let session_name = format!("wcxreg-{}-{unique}", std::process::id());
    let mut config = CaptureSessionConfig::file_system(
        session_name,
        artifact_root.join("capture.etl"),
        artifact_root.join("capture.xml"),
    );
    config.providers = vec![CaptureProvider::Process, CaptureProvider::Registry];
    if let Some(maximum_xml_bytes) = maximum_xml_bytes {
        config.resource_limits.maximum_xml_bytes = maximum_xml_bytes;
    }
    let session = CaptureSession::start(config)?;
    std::fs::write(&ready_path, b"ready")?;
    let mut done = false;
    for _ in 0..12000 {
        if done_path.exists() {
            done = true;
            break;
        }
        std::thread::sleep(std::time::Duration::from_millis(10));
    }
    if !done {
        let _ = session.cancel();
        return Err("timed out waiting for the external registry writer".into());
    }
    let recording = session.stop_and_parse()?;
    let scope = wcleaner_capture::CaptureRecordScope {
        file_root: None,
        registry_root: Some(registry_root.to_string()),
    };
    let conversion = captured_change_records_with_options(
        &recording.trace.events,
        &scope,
        &recording.record_conversion_options(),
    );
    println!(
        "{}",
        serde_json::json!({
            "artifact_root": artifact_root,
            "capture_ready_path": ready_path,
            "done_path": done_path,
            "registry_root": registry_root,
            "completeness": recording.completeness,
            "event_count": recording.trace.events.len(),
            "record_count": conversion.records.len(),
            "unresolved_file_mutation_events": conversion.unresolved_file_mutation_events,
            "unresolved_registry_mutation_events": conversion.unresolved_registry_mutation_events,
            "records": conversion.records,
        })
    );
    Ok(())
}

fn run_preopen_registry_probe(root: &std::path::Path) -> Result<(), Box<dyn std::error::Error>> {
    std::fs::create_dir_all(root)?;
    let unique = SystemTime::now().duration_since(UNIX_EPOCH)?.as_millis();
    let artifact_root =
        std::env::temp_dir().join(format!("wc-preopen-probe-{}-{unique}", std::process::id()));
    std::fs::create_dir_all(&artifact_root)?;
    let key_relative = format!(
        r"Software\WCleanerCaptureProbe\preopen-{}-{unique}",
        std::process::id()
    );
    let registry_root = format!(r"HKCU\{key_relative}");
    let ready_path = artifact_root.join("preopen-ready");
    let go_path = artifact_root.join("preopen-go");
    let done_path = artifact_root.join("preopen-done");
    let quote = |value: &str| format!("'{}'", value.replace('\'', "''"));
    let script = format!(
        "$ErrorActionPreference = 'Stop'\n$key = [Microsoft.Win32.Registry]::CurrentUser.CreateSubKey({})\n[System.IO.File]::WriteAllText({}, 'ready')\nwhile (-not (Test-Path {})) {{ Start-Sleep -Milliseconds 10 }}\n$key.SetValue('PreOpenedValue', 'one')\n$key.SetValue('PreOpenedValue', 'two')\n$key.DeleteValue('PreOpenedValue')\n$child = $key.CreateSubKey('Child')\n$child.SetValue('ChildValue', 'child')\n$child.Close()\n$key.DeleteSubKey('Child')\n$key.Close()\n[System.IO.File]::WriteAllText({}, 'done')\n",
        quote(&key_relative),
        quote(&ready_path.display().to_string()),
        quote(&go_path.display().to_string()),
        quote(&done_path.display().to_string()),
    );
    let script_path = artifact_root.join("preopen.ps1");
    std::fs::write(&script_path, script)?;
    let mut powershell = Command::new("powershell")
        .arg("-NoProfile")
        .arg("-ExecutionPolicy")
        .arg("Bypass")
        .arg("-File")
        .arg(&script_path)
        .spawn()?;
    let powershell_pid = powershell.id();
    wait_for_probe_file(&ready_path)?;

    let session_name = format!("wcpre-{}-{unique}", std::process::id());
    let mut config = CaptureSessionConfig::file_system(
        session_name,
        artifact_root.join("capture.etl"),
        artifact_root.join("capture.xml"),
    );
    config.providers = vec![CaptureProvider::Process, CaptureProvider::Registry];
    let session = CaptureSession::start(config)?;
    std::fs::write(&go_path, b"go")?;
    wait_for_probe_file(&done_path)?;
    let powershell_status = powershell.wait()?;
    let recording = session.stop_and_parse()?;
    let _ = run_reg(&["delete", &registry_root, "/f"]);

    let scope = wcleaner_capture::CaptureRecordScope {
        file_root: None,
        registry_root: Some(registry_root.clone()),
    };
    let conversion = captured_change_records_with_options(
        &recording.trace.events,
        &scope,
        &recording.record_conversion_options(),
    );
    let unresolved_registry_mutation_events = conversion.unresolved_registry_mutation_events;
    let records = conversion.records;
    let powershell_registry_events = recording
        .trace
        .events
        .iter()
        .filter(|event| {
            event.provider == wcleaner_capture::KERNEL_REGISTRY_PROVIDER
                && event.process_id == Some(powershell_pid)
        })
        .collect::<Vec<_>>();
    println!(
        "{}",
        serde_json::json!({
            "artifact_root": artifact_root,
            "registry_root": registry_root,
            "powershell_pid": powershell_pid,
            "powershell_status": powershell_status.to_string(),
            "completeness": recording.completeness,
            "event_count": recording.trace.events.len(),
            "record_count": records.len(),
            "unresolved_registry_mutation_events": unresolved_registry_mutation_events,
            "records": records,
            "powershell_registry_events": powershell_registry_events,
        })
    );
    Ok(())
}

fn run_interrupted_victim(
    root: &std::path::Path,
    session_name: &str,
) -> Result<(), Box<dyn std::error::Error>> {
    std::fs::create_dir_all(root)?;
    let config = CaptureSessionConfig::file_system(
        session_name,
        root.join("capture.etl"),
        root.join("capture.xml"),
    );
    let _session = CaptureSession::start(config)?;
    std::fs::write(root.join("victim-ready"), b"ready")?;
    loop {
        std::thread::sleep(std::time::Duration::from_secs(60));
    }
}

fn run_interrupted_recovery_probe(
    root: &std::path::Path,
) -> Result<(), Box<dyn std::error::Error>> {
    std::fs::create_dir_all(root)?;
    let unique = SystemTime::now().duration_since(UNIX_EPOCH)?.as_millis();
    let current_exe = std::env::current_exe()?;
    let mut cases = Vec::new();
    for missing_kernel_session in [false, true] {
        let case_name = if missing_kernel_session {
            "missing-kernel-session"
        } else {
            "live-kernel-session"
        };
        let case_root = root.join(case_name);
        let session_name = format!(
            "wcint-{}-{unique}-{}",
            std::process::id(),
            if missing_kernel_session { "m" } else { "l" }
        );
        let mut victim = Command::new(&current_exe)
            .arg("--root")
            .arg(&case_root)
            .arg("--interrupted-victim")
            .arg("--victim-session-name")
            .arg(&session_name)
            .spawn()?;
        let victim_pid = victim.id();
        wait_for_probe_file(&case_root.join("victim-ready"))?;
        let state_path = capture_session_state_path(&case_root.join("capture.etl"));
        let recovery_after_start = inspect_capture_session_state(&state_path)?;
        victim.kill()?;
        let victim_status = victim.wait()?;
        let running_after_owner_kill = logman_session_running(&session_name)?;
        if missing_kernel_session {
            // Approximate the post-reboot boundary: the kernel trace is gone
            // while the on-disk journal still says Active.
            let _ = Command::new("logman")
                .args(["stop", &session_name, "-ets"])
                .output();
            let _ = Command::new("logman")
                .args(["delete", &session_name])
                .output();
        }
        let running_before_reconcile = logman_session_running(&session_name)?;
        let recovery_after_reconcile = reconcile_interrupted_capture_session(&state_path)?;
        let recovery_second_reconcile = reconcile_interrupted_capture_session(&state_path)?;
        let running_after_reconcile = logman_session_running(&session_name)?;
        let state_json = std::fs::read_to_string(&state_path).unwrap_or_default();
        cases.push(serde_json::json!({
            "case": case_name,
            "session_name": session_name,
            "victim_pid": victim_pid,
            "victim_status": victim_status.to_string(),
            "recovery_after_start": recovery_after_start,
            "running_after_owner_kill": running_after_owner_kill,
            "running_before_reconcile": running_before_reconcile,
            "recovery_after_reconcile": recovery_after_reconcile,
            "recovery_second_reconcile": recovery_second_reconcile,
            "running_after_reconcile": running_after_reconcile,
            "etl_exists": case_root.join("capture.etl").exists(),
            "xml_exists": case_root.join("capture.xml").exists(),
            "state_json": state_json,
        }));
    }
    println!("{}", serde_json::json!({ "interrupted_cases": cases }));
    Ok(())
}

fn logman_session_running(session_name: &str) -> std::io::Result<bool> {
    let output = Command::new("logman").args(["query", "-ets"]).output()?;
    if !output.status.success() {
        return Err(std::io::Error::other(format!(
            "logman query -ets failed with {}",
            output.status
        )));
    }
    let stdout = String::from_utf8_lossy(&output.stdout);
    Ok(stdout.lines().any(|line| {
        line.split_whitespace()
            .next()
            .is_some_and(|name| name == session_name)
    }))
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

fn run_hardlink_operations(root: &std::path::Path) -> std::io::Result<()> {
    let source = root.join("hardlink-source.txt");
    let link = root.join("hardlink-link.txt");
    std::fs::write(&source, b"source-v1")?;
    std::fs::hard_link(&source, &link)?;
    use std::io::Write as _;
    let mut linked = std::fs::OpenOptions::new().append(true).open(&link)?;
    linked.write_all(b"-through-link")?;
    drop(linked);
    std::fs::remove_file(&link)?;
    let mut source_file = std::fs::OpenOptions::new().append(true).open(&source)?;
    source_file.write_all(b"-after-unlink")?;
    Ok(())
}

fn run_registry_operations(root: &str) -> Result<(), Box<dyn std::error::Error>> {
    run_reg(&["add", root, "/v", "InstallDir", "/d", "one", "/f"])?;
    run_reg(&["add", root, "/v", "InstallDir", "/d", "two", "/f"])?;
    let child = format!("{root}\\Child");
    run_reg(&["add", &child, "/v", "ChildValue", "/d", "child", "/f"])?;
    run_reg(&["add", root, "/v", "Temporary", "/d", "temp", "/f"])?;
    run_reg(&["delete", root, "/v", "Temporary", "/f"])?;
    run_reg(&["delete", &child, "/f"])?;
    run_reg(&["delete", root, "/f"])?;
    Ok(())
}

fn run_reg(args: &[&str]) -> Result<(), Box<dyn std::error::Error>> {
    let output = Command::new("reg.exe").args(args).output()?;
    if output.status.success() {
        return Ok(());
    }
    Err(format!("reg.exe {} failed with {}", args.join(" "), output.status).into())
}

fn run_noise_child_operations(root: &std::path::Path) -> std::io::Result<()> {
    for index in 0..80 {
        let source = root.join(format!("noise-{index}.tmp"));
        let renamed = root.join(format!("noise-{index}.renamed"));
        std::fs::write(&source, b"noise-created")?;
        std::fs::write(&source, b"noise-modified")?;
        std::fs::rename(&source, &renamed)?;
        std::fs::remove_file(&renamed)?;
        std::thread::sleep(std::time::Duration::from_millis(20));
    }
    std::fs::write(root.join("noise-persistent.txt"), b"noise-persistent")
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
