use std::collections::BTreeMap;
use std::path::{Path, PathBuf};
use std::process::Command as ProcessCommand;
use std::time::{Instant, SystemTime, UNIX_EPOCH};

use clap::{Parser, Subcommand};
use wcleaner_capture_benchmark::{
    CaptureBenchmarkError, CaptureComparisonInput, CaptureOperation, CapturePauseRange,
    CaptureSessionRecovery, KERNEL_REGISTRY_PROVIDER, KernelCaptureBuffering, ProcessRole,
    TraceCompleteness, cancel_capture_session_state,
    capture_kernel_file_and_registry_events_with_buffering,
    capture_kernel_file_events_with_buffering, capture_session_state_path,
    compare_snapshot_with_events, format_capture_system_time, incomplete_trace_fallback,
    inspect_capture_session_state, kernel_file_observations, kernel_registry_observations,
    measure_wall_clock, parse_tracerpt_xml_detailed,
    synthetic_ground_truth_with_bulk_mode_and_lifecycle, synthetic_paths,
    validate_kernel_capture_buffering,
};

#[derive(Parser)]
struct Cli {
    #[command(subcommand)]
    command: Command,
}

#[derive(Subcommand)]
enum Command {
    RunSynthetic {
        #[arg(long)]
        root: PathBuf,
        #[arg(long)]
        output: PathBuf,
        #[arg(long, default_value_t = 100)]
        bulk_files: usize,
        #[arg(long, default_value_t = 0)]
        paused_noise_files: usize,
        #[arg(long, default_value_t = 0)]
        excluded_noise_files: usize,
        #[arg(long, default_value_t = 0)]
        lifecycle_files: usize,
        #[arg(long)]
        include_registry: bool,
        #[arg(long)]
        etw_buffer_size_kb: Option<u32>,
        #[arg(long)]
        etw_minimum_buffers: Option<u32>,
        #[arg(long)]
        etw_maximum_buffers: Option<u32>,
        #[arg(long)]
        script_first_launch: bool,
        #[arg(long, conflicts_with = "script_first_launch")]
        shell_first_launch: bool,
        #[arg(long)]
        brokered_noise: bool,
        #[arg(long)]
        cancel_during_capture: bool,
    },
    #[command(hide = true)]
    InspectTraceXml {
        #[arg(long)]
        xml: PathBuf,
        #[arg(long)]
        registry_root: Option<String>,
        #[arg(long)]
        file_root: Option<PathBuf>,
    },
    #[command(hide = true)]
    HelperNoiseBroker {
        #[arg(long)]
        path: PathBuf,
        #[arg(long)]
        contents: String,
        #[arg(long)]
        wait_trigger: PathBuf,
    },
    #[command(hide = true)]
    HelperWrite {
        #[arg(long)]
        path: PathBuf,
        #[arg(long)]
        contents: String,
        #[arg(long)]
        spawn_grandchild: bool,
        #[arg(long)]
        wait_trigger: Option<PathBuf>,
    },
}

fn main() -> Result<(), CaptureBenchmarkError> {
    if std::env::args_os().len() == 1
        && std::env::current_exe()
            .ok()
            .and_then(|exe| {
                exe.file_stem()
                    .map(|stem| stem.to_string_lossy().into_owned())
            })
            .is_some_and(|stem| stem.eq_ignore_ascii_case("first-run"))
    {
        return self_contained_first_run_write();
    }
    let cli = Cli::parse();
    match cli.command {
        Command::RunSynthetic {
            root,
            output,
            bulk_files,
            paused_noise_files,
            excluded_noise_files,
            lifecycle_files,
            include_registry,
            etw_buffer_size_kb,
            etw_minimum_buffers,
            etw_maximum_buffers,
            script_first_launch,
            shell_first_launch,
            brokered_noise,
            cancel_during_capture,
        } => run_synthetic(
            &root,
            &output,
            SyntheticBenchmarkOptions {
                bulk_files,
                paused_noise_files,
                excluded_noise_files,
                lifecycle_files,
                include_registry,
                script_first_launch,
                shell_first_launch,
                brokered_noise,
                cancel_during_capture,
                buffering: KernelCaptureBuffering {
                    buffer_size_kb: etw_buffer_size_kb,
                    minimum_buffers: etw_minimum_buffers,
                    maximum_buffers: etw_maximum_buffers,
                },
            },
        ),
        Command::InspectTraceXml {
            xml,
            registry_root,
            file_root,
        } => {
            let parsed = parse_tracerpt_xml_detailed(&std::fs::read_to_string(xml)?)?;
            let registry_events = parsed
                .events
                .iter()
                .filter(|event| event.provider == KERNEL_REGISTRY_PROVIDER)
                .count();
            let rename_path_events = parsed
                .events
                .iter()
                .filter(|event| event.task == "RenamePath")
                .count();
            let delete_path_events = parsed
                .events
                .iter()
                .filter(|event| event.task == "DeletePath")
                .count();
            let write_path_events = parsed
                .events
                .iter()
                .filter(|event| event.task == "Write")
                .count();
            let process_create_time_events = parsed
                .events
                .iter()
                .filter(|event| event.process_create_time.is_some())
                .count();
            let process_exit_time_events = parsed
                .events
                .iter()
                .filter(|event| event.process_exit_time.is_some())
                .count();
            let registry_mutations = registry_root.as_deref().map(|root| {
                kernel_registry_observations(&parsed.events, &BTreeMap::new(), root).len()
            });
            let (rename_observation_counts, modification_count) = file_root
                .as_deref()
                .map(|root| {
                    let observations =
                        kernel_file_observations(&parsed.events, &BTreeMap::new(), root);
                    let operation_count = |operation| {
                        observations
                            .iter()
                            .filter(|observation| observation.operation == operation)
                            .count()
                    };
                    let renames = operation_count(CaptureOperation::Rename);
                    let with_sources = observations
                        .iter()
                        .filter(|observation| {
                            observation.operation == CaptureOperation::Rename
                                && observation.source_path.is_some()
                        })
                        .count();
                    let modifications = operation_count(CaptureOperation::Modify);
                    (
                        format!("{renames}/{with_sources}"),
                        modifications.to_string(),
                    )
                })
                .unwrap_or_else(|| ("not-scoped".into(), "not-scoped".into()));
            println!(
                "events={} registry-events={} registry-mutations={} rename-path-events={} delete-path-events={} write-path-events={} process-create-times={} process-exit-times={} rename-observations/with-sources={} modify-observations={} events-lost={} buffers-lost={}",
                parsed.events.len(),
                registry_events,
                registry_mutations
                    .map(|count| count.to_string())
                    .unwrap_or_else(|| "not-scoped".into()),
                rename_path_events,
                delete_path_events,
                write_path_events,
                process_create_time_events,
                process_exit_time_events,
                rename_observation_counts,
                modification_count,
                parsed.events_lost,
                parsed.buffers_lost
            );
            Ok(())
        }
        Command::HelperNoiseBroker {
            path,
            contents,
            wait_trigger,
        } => helper_noise_broker(&path, &contents, &wait_trigger),
        Command::HelperWrite {
            path,
            contents,
            spawn_grandchild,
            wait_trigger,
        } => helper_write(&path, &contents, spawn_grandchild, wait_trigger.as_deref()),
    }
}

struct SyntheticBenchmarkOptions {
    bulk_files: usize,
    paused_noise_files: usize,
    excluded_noise_files: usize,
    lifecycle_files: usize,
    include_registry: bool,
    script_first_launch: bool,
    shell_first_launch: bool,
    brokered_noise: bool,
    cancel_during_capture: bool,
    buffering: KernelCaptureBuffering,
}

#[derive(Clone, Copy)]
struct SyntheticOperationOptions {
    bulk_files: usize,
    script_first_launch: bool,
    shell_first_launch: bool,
    paused_noise_files: usize,
    excluded_noise_files: usize,
    lifecycle_files: usize,
}

fn run_synthetic(
    root: &Path,
    output: &Path,
    options: SyntheticBenchmarkOptions,
) -> Result<(), CaptureBenchmarkError> {
    let SyntheticBenchmarkOptions {
        bulk_files,
        paused_noise_files,
        excluded_noise_files,
        lifecycle_files,
        include_registry,
        script_first_launch,
        shell_first_launch,
        brokered_noise,
        cancel_during_capture,
        buffering,
    } = options;
    let operation_options = SyntheticOperationOptions {
        bulk_files,
        script_first_launch,
        shell_first_launch,
        paused_noise_files,
        excluded_noise_files,
        lifecycle_files,
    };
    if root.exists() && std::fs::read_dir(root)?.next().is_some() {
        return Err(CaptureBenchmarkError::InvalidInput(
            "synthetic capture root must be absent or empty".into(),
        ));
    }
    validate_kernel_capture_buffering(&buffering)?;
    std::fs::create_dir_all(root)?;
    let canonical_root = std::fs::canonicalize(root)?;
    let root_text = canonical_root.display().to_string();
    let root_path = PathBuf::from(root_text.strip_prefix(r"\\?\").unwrap_or(&root_text));
    let root = root_path.as_path();
    let baseline_target = root.join("baseline-target");
    let captured_target = root.join("captured-target");
    let trace_dir = root.join("trace");
    std::fs::create_dir_all(&baseline_target)?;
    std::fs::create_dir_all(&captured_target)?;
    std::fs::create_dir_all(&trace_dir)?;
    prepare_lifecycle_fixture(&baseline_target, lifecycle_files)?;
    prepare_lifecycle_fixture(&captured_target, lifecycle_files)?;

    let baseline_operation_options = SyntheticOperationOptions {
        paused_noise_files: 0,
        excluded_noise_files: 0,
        ..operation_options
    };
    let (baseline_noise, baseline_noise_trigger) =
        start_noise_writer(&baseline_target, brokered_noise)?;
    let (baseline_ms, baseline_result) = measure_wall_clock(|| {
        perform_synthetic_operations_with_noise_writer(
            &baseline_target,
            &baseline_operation_options,
            baseline_noise,
            &baseline_noise_trigger,
        )
        .map(|_| ())
    });
    baseline_result?;
    let before_capture_snapshot = (lifecycle_files > 0)
        .then(|| wcleaner_scanner::snapshot_file_tree(&captured_target, 100_000));

    let (etl_path, xml_path) = synthetic_paths(&trace_dir);
    let session_name = format!("wc-capture-{}", std::process::id());
    let mut captured_ms = 0u128;
    let (noise, noise_trigger) = start_noise_writer(&captured_target, brokered_noise)?;
    let capture_started = Instant::now();
    let (operation_outcome, trace) = if include_registry {
        capture_kernel_file_and_registry_events_with_buffering(
            &session_name,
            &etl_path,
            &xml_path,
            buffering,
            || {
                let outcome = timed_synthetic_operations(
                    &captured_target,
                    &operation_options,
                    noise,
                    &noise_trigger,
                    &mut captured_ms,
                )?;
                if cancel_during_capture {
                    cancel_active_capture_measurement(&etl_path)?;
                }
                Ok(outcome)
            },
        )?
    } else {
        capture_kernel_file_events_with_buffering(
            &session_name,
            &etl_path,
            &xml_path,
            buffering,
            || {
                let outcome = timed_synthetic_operations(
                    &captured_target,
                    &operation_options,
                    noise,
                    &noise_trigger,
                    &mut captured_ms,
                )?;
                if cancel_during_capture {
                    cancel_active_capture_measurement(&etl_path)?;
                }
                Ok(outcome)
            },
        )?
    };
    let capture_lifecycle_ms = capture_started.elapsed().as_millis();
    let roles = operation_outcome.roles;
    let pause_ranges = operation_outcome.pause_ranges;
    let excluded_paths = operation_outcome.excluded_paths;
    let trace_bytes = std::fs::metadata(&etl_path)
        .map(|metadata| metadata.len())
        .unwrap_or(0);
    let xml_bytes = std::fs::metadata(&xml_path)
        .map(|metadata| metadata.len())
        .unwrap_or(0);
    let dropped_events = trace.events_lost.saturating_add(trace.buffers_lost);
    let recovery = inspect_capture_session_state(&capture_session_state_path(&etl_path))?;
    let completeness = match recovery {
        CaptureSessionRecovery::NoState
        | CaptureSessionRecovery::InterruptedRequiresSnapshotReconciliation => {
            TraceCompleteness::RestartBoundaryMissing
        }
        CaptureSessionRecovery::CancelledDiscard => TraceCompleteness::Cancelled,
        CaptureSessionRecovery::Finalized => {
            if dropped_events != 0 {
                TraceCompleteness::EventsDropped { dropped_events }
            } else {
                TraceCompleteness::Complete
            }
        }
    };
    let ground_truth = synthetic_ground_truth_with_bulk_mode_and_lifecycle(
        bulk_files,
        script_first_launch,
        lifecycle_files,
    );
    let mut report = compare_snapshot_with_events(CaptureComparisonInput {
        pause_ranges: &pause_ranges,
        excluded_paths: &excluded_paths,
        root: &captured_target,
        ground_truth: &ground_truth,
        events: &trace.events,
        process_roles: &roles,
        baseline_wall_clock_millis: baseline_ms,
        captured_wall_clock_millis: captured_ms,
        trace_bytes,
        xml_bytes,
        capture_lifecycle_wall_clock_millis: capture_lifecycle_ms,
        completeness,
        before_snapshot: before_capture_snapshot.as_ref(),
        lifecycle_file_sets: lifecycle_files,
    });
    if script_first_launch
        && report.completeness == TraceCompleteness::Complete
        && report.event_tracing.evaluation.first_launch_attributed
            < report.event_tracing.evaluation.first_launch_expected
    {
        report.completeness = TraceCompleteness::AttributionAmbiguous;
        report.fallback = incomplete_trace_fallback(report.completeness);
    }
    if let Some(parent) = output.parent() {
        std::fs::create_dir_all(parent)?;
    }
    std::fs::write(output, serde_json::to_vec_pretty(&report)?)?;
    println!(
        "capture benchmark: snapshot recall={}/{} etw recall={}/{} first-launch attributed={}/{} child attributed={}/{}",
        report.snapshot.evaluation.matched_operations,
        report.snapshot.evaluation.expected_operations,
        report.event_tracing.evaluation.matched_operations,
        report.event_tracing.evaluation.expected_operations,
        report.event_tracing.evaluation.first_launch_attributed,
        report.event_tracing.evaluation.first_launch_expected,
        report.event_tracing.evaluation.child_process_attributed,
        report.event_tracing.evaluation.child_process_expected,
    );
    Ok(())
}

struct SyntheticOperationsOutcome {
    roles: BTreeMap<u32, ProcessRole>,
    pause_ranges: Vec<CapturePauseRange>,
    excluded_paths: Vec<PathBuf>,
}

fn cancel_active_capture_measurement(etl_path: &Path) -> Result<(), CaptureBenchmarkError> {
    if cancel_capture_session_state(&capture_session_state_path(etl_path))? {
        Ok(())
    } else {
        Err(CaptureBenchmarkError::InvalidInput(
            "capture cancellation measurement did not find an active capture marker".into(),
        ))
    }
}

fn timed_synthetic_operations(
    root: &Path,
    options: &SyntheticOperationOptions,
    noise: std::process::Child,
    noise_trigger: &Path,
    captured_ms: &mut u128,
) -> Result<SyntheticOperationsOutcome, CaptureBenchmarkError> {
    let (elapsed, result) = measure_wall_clock(|| {
        perform_synthetic_operations_with_noise_writer(root, options, noise, noise_trigger)
    });
    *captured_ms = elapsed;
    result
}

fn prepare_lifecycle_fixture(
    root: &Path,
    lifecycle_files: usize,
) -> Result<(), CaptureBenchmarkError> {
    if lifecycle_files == 0 {
        return Ok(());
    }
    let seed_dir = root.join("seed");
    std::fs::create_dir_all(&seed_dir)?;
    for index in 0..lifecycle_files {
        std::fs::write(
            seed_dir.join(format!("modified-{index:03}.dat")),
            b"before-modify",
        )?;
        std::fs::write(
            seed_dir.join(format!("deleted-{index:03}.dat")),
            b"before-delete",
        )?;
        std::fs::write(
            seed_dir.join(format!("rename-before-{index:03}.dat")),
            b"before-rename",
        )?;
    }
    Ok(())
}

fn start_noise_writer(
    root: &Path,
    brokered_noise: bool,
) -> Result<(std::process::Child, PathBuf), CaptureBenchmarkError> {
    let nonce = SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .unwrap_or_default()
        .as_nanos();
    let trigger_path = std::env::temp_dir().join(format!(
        "wc-capture-noise-trigger-{}-{nonce}.tmp",
        std::process::id()
    ));
    let noise_path = root.join("noise").join("background.tmp");
    let noise = if brokered_noise {
        spawn_noise_broker(&noise_path, "background-noise", &trigger_path)?
    } else {
        spawn_waiting_helper(&noise_path, "background-noise", &trigger_path)?
    };
    std::thread::sleep(std::time::Duration::from_millis(25));
    Ok((noise, trigger_path))
}

fn perform_synthetic_operations_with_noise_writer(
    root: &Path,
    options: &SyntheticOperationOptions,
    noise: std::process::Child,
    trigger_path: &Path,
) -> Result<SyntheticOperationsOutcome, CaptureBenchmarkError> {
    let result = perform_synthetic_operations(root, options, trigger_path);
    if result.is_err() {
        let _ = std::fs::write(trigger_path, b"noise-stop");
    }
    let wait_result = wait_helper(noise, "synthetic noise writer");
    let _ = std::fs::remove_file(trigger_path);
    let outcome = result?;
    wait_result?;
    Ok(outcome)
}

fn perform_synthetic_operations(
    root: &Path,
    options: &SyntheticOperationOptions,
    noise_trigger: &Path,
) -> Result<SyntheticOperationsOutcome, CaptureBenchmarkError> {
    let SyntheticOperationOptions {
        bulk_files,
        script_first_launch,
        shell_first_launch,
        paused_noise_files,
        excluded_noise_files,
        lifecycle_files,
        ..
    } = *options;
    std::fs::create_dir_all(root.join("app"))?;
    std::fs::write(root.join("app").join("app.exe"), b"synthetic-app")?;
    std::fs::write(root.join("app").join("config.ini"), b"synthetic-config")?;
    if bulk_files > 0 {
        let bulk_dir = root.join("bulk");
        std::fs::create_dir_all(&bulk_dir)?;
        for index in 0..bulk_files {
            std::fs::write(
                bulk_dir.join(format!("bulk-{index:03}.dat")),
                format!("bulk-payload-{index}"),
            )?;
        }
    }
    for index in 0..lifecycle_files {
        let seed_dir = root.join("seed");
        std::fs::write(
            seed_dir.join(format!("modified-{index:03}.dat")),
            b"after-modify-payload",
        )?;
        std::fs::remove_file(seed_dir.join(format!("deleted-{index:03}.dat")))?;
        std::fs::rename(
            seed_dir.join(format!("rename-before-{index:03}.dat")),
            seed_dir.join(format!("rename-after-{index:03}.dat")),
        )?;
    }

    std::fs::write(noise_trigger, b"noise-start")?;
    let child = spawn_helper(
        &root.join("app").join("child-state.dat"),
        "child-state",
        true,
    )?;
    let first_run_output = root.join("user").join("first-run.dat");
    let first = if script_first_launch {
        let script_path = root.join("app").join("first-run.cmd");
        let user_file = root.join("user").join("first-run.dat");
        std::fs::write(
            &script_path,
            format!(
                "@echo off\r\nmkdir \"{}\" 2>nul\r\necho first-run>\"{}\"\r\n",
                root.join("user").display(),
                user_file.display()
            ),
        )?;
        ProcessCommand::new("cmd.exe")
            .arg("/c")
            .arg(&script_path)
            .stdout(std::process::Stdio::null())
            .stderr(std::process::Stdio::piped())
            .spawn()?
    } else {
        let first_launch_exe = root.join("app").join("first-run.exe");
        std::fs::copy(std::env::current_exe()?, &first_launch_exe)?;
        if shell_first_launch {
            ProcessCommand::new("explorer.exe")
                .arg(&first_launch_exe)
                .stdout(std::process::Stdio::null())
                .stderr(std::process::Stdio::piped())
                .spawn()?
        } else {
            ProcessCommand::new(&first_launch_exe)
                .stdout(std::process::Stdio::null())
                .stderr(std::process::Stdio::piped())
                .spawn()?
        }
    };
    let roles = BTreeMap::from([
        (std::process::id(), ProcessRole::Installer),
        (child.id(), ProcessRole::ChildProcess),
    ]);
    wait_helper(child, "child")?;
    if shell_first_launch && !script_first_launch {
        first.wait_with_output()?;
        wait_for_file(&first_run_output, "shell-launched first run")?;
    } else {
        wait_helper(first, "first launch")?;
    }
    let mut excluded_paths = Vec::new();
    if excluded_noise_files > 0 {
        let excluded_dir = root.join("excluded-noise");
        std::fs::create_dir_all(&excluded_dir)?;
        for index in 0..excluded_noise_files {
            let path = excluded_dir.join(format!("excluded-{index:03}.dat"));
            std::fs::write(&path, b"excluded-noise")?;
        }
        excluded_paths.push(excluded_dir);
    }
    let mut pause_ranges = Vec::new();
    if paused_noise_files > 0 {
        let started_system_time = format_capture_system_time(SystemTime::now());
        let paused_dir = root.join("paused-noise");
        std::fs::create_dir_all(&paused_dir)?;
        for index in 0..paused_noise_files {
            let path = paused_dir.join(format!("paused-{index:03}.dat"));
            std::fs::write(&path, b"paused-noise")?;
            std::fs::remove_file(&path)?;
        }
        std::fs::remove_dir(&paused_dir)?;
        let ended_system_time = format_capture_system_time(SystemTime::now());
        pause_ranges.push(CapturePauseRange {
            started_system_time,
            ended_system_time,
        });
    }
    Ok(SyntheticOperationsOutcome {
        roles,
        pause_ranges,
        excluded_paths,
    })
}

fn spawn_noise_broker(
    path: &Path,
    contents: &str,
    wait_trigger: &Path,
) -> Result<std::process::Child, CaptureBenchmarkError> {
    Ok(ProcessCommand::new(std::env::current_exe()?)
        .arg("helper-noise-broker")
        .arg("--path")
        .arg(path)
        .arg("--contents")
        .arg(contents)
        .arg("--wait-trigger")
        .arg(wait_trigger)
        .stdout(std::process::Stdio::null())
        .stderr(std::process::Stdio::piped())
        .spawn()?)
}

fn spawn_waiting_helper(
    path: &Path,
    contents: &str,
    wait_trigger: &Path,
) -> Result<std::process::Child, CaptureBenchmarkError> {
    spawn_helper_with_exe(
        &std::env::current_exe()?,
        path,
        contents,
        false,
        Some(wait_trigger),
    )
}

fn spawn_helper(
    path: &Path,
    contents: &str,
    spawn_grandchild: bool,
) -> Result<std::process::Child, CaptureBenchmarkError> {
    spawn_helper_with_exe(
        &std::env::current_exe()?,
        path,
        contents,
        spawn_grandchild,
        None,
    )
}

fn spawn_helper_with_exe(
    exe: &Path,
    path: &Path,
    contents: &str,
    spawn_grandchild: bool,
    wait_trigger: Option<&Path>,
) -> Result<std::process::Child, CaptureBenchmarkError> {
    let mut command = ProcessCommand::new(exe);
    command
        .arg("helper-write")
        .arg("--path")
        .arg(path)
        .arg("--contents")
        .arg(contents)
        .args(spawn_grandchild.then_some("--spawn-grandchild"));
    if let Some(wait_trigger) = wait_trigger {
        command.arg("--wait-trigger").arg(wait_trigger);
    }
    Ok(command
        .stdout(std::process::Stdio::null())
        .stderr(std::process::Stdio::piped())
        .spawn()?)
}

fn wait_for_file(path: &Path, label: &str) -> Result<(), CaptureBenchmarkError> {
    for _ in 0..1000 {
        if path.is_file() {
            return Ok(());
        }
        std::thread::sleep(std::time::Duration::from_millis(10));
    }
    Err(CaptureBenchmarkError::InvalidInput(format!(
        "{label} did not produce {}",
        path.display()
    )))
}

fn self_contained_first_run_write() -> Result<(), CaptureBenchmarkError> {
    let exe = std::env::current_exe()?;
    let app_dir = exe.parent().ok_or_else(|| {
        CaptureBenchmarkError::InvalidInput("first-run executable has no parent directory".into())
    })?;
    let install_root = app_dir.parent().ok_or_else(|| {
        CaptureBenchmarkError::InvalidInput(
            "first-run executable is not beneath an install root".into(),
        )
    })?;
    let user_dir = install_root.join("user");
    std::fs::create_dir_all(&user_dir)?;
    std::fs::write(user_dir.join("first-run.dat"), b"first-run")?;
    Ok(())
}

fn wait_helper(child: std::process::Child, label: &str) -> Result<(), CaptureBenchmarkError> {
    let output = child.wait_with_output()?;
    if output.status.success() {
        return Ok(());
    }
    Err(CaptureBenchmarkError::InvalidInput(format!(
        "{label} helper failed: {}",
        String::from_utf8_lossy(&output.stderr)
    )))
}

fn helper_noise_broker(
    path: &Path,
    contents: &str,
    wait_trigger: &Path,
) -> Result<(), CaptureBenchmarkError> {
    wait_for_trigger(wait_trigger)?;
    let child = spawn_helper(path, contents, false)?;
    wait_helper(child, "brokered noise writer")
}

fn wait_for_trigger(trigger: &Path) -> Result<(), CaptureBenchmarkError> {
    for _ in 0..2000 {
        if trigger.is_file() {
            return Ok(());
        }
        std::thread::sleep(std::time::Duration::from_millis(5));
    }
    Err(CaptureBenchmarkError::InvalidInput(format!(
        "timed out waiting for noise trigger {}",
        trigger.display()
    )))
}

fn helper_write(
    path: &Path,
    contents: &str,
    spawn_grandchild: bool,
    wait_trigger: Option<&Path>,
) -> Result<(), CaptureBenchmarkError> {
    if let Some(trigger) = wait_trigger {
        wait_for_trigger(trigger)?;
    }
    if let Some(parent) = path.parent() {
        std::fs::create_dir_all(parent)?;
    }
    if spawn_grandchild {
        let grandchild_path = path
            .parent()
            .unwrap_or_else(|| Path::new("."))
            .join("grandchild-state.dat");
        let grandchild = spawn_helper(&grandchild_path, "grandchild-state", false)?;
        wait_helper(grandchild, "grandchild")?;
    }
    std::fs::write(path, contents.as_bytes())?;
    Ok(())
}
