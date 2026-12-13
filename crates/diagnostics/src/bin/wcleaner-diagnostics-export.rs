use std::path::PathBuf;
use std::process::Command;
use std::time::{SystemTime, UNIX_EPOCH};

use clap::Parser;
use serde_json::Value;
use wcleaner_diagnostics::{
    DiagnosticApplication, DiagnosticInput, DiagnosticSection, DiagnosticSystem, prepare_export,
    write_approved_export,
};

#[derive(Parser)]
#[command(
    name = "wcleaner-diagnostics-export",
    about = "Review and write a local redacted diagnostics export"
)]
struct Cli {
    #[arg(long)]
    output: PathBuf,
    #[arg(long)]
    database: Option<PathBuf>,
    #[arg(long, default_value_t = 100)]
    operation_history_limit: usize,
    #[arg(long)]
    os_product: Option<String>,
    #[arg(long)]
    os_version: Option<String>,
    #[arg(long)]
    os_build: Option<u32>,
    #[arg(long)]
    architecture: Option<String>,
    #[arg(long)]
    application_version: Option<String>,
}

fn main() -> Result<(), Box<dyn std::error::Error>> {
    let cli = Cli::parse();
    let generated_epoch_seconds = SystemTime::now().duration_since(UNIX_EPOCH)?.as_secs();
    let export_id = format!(
        "diagnostics-{}-{}",
        generated_epoch_seconds,
        std::process::id()
    );
    let mut sections = vec![DiagnosticSection {
        section_id: "export-notice".into(),
        title: "Export notice".into(),
        entries: vec![wcleaner_diagnostics::DiagnosticEntry::Text {
            label: "boundary".into(),
            value: "local review export only; no automatic upload or telemetry".into(),
        }],
    }];
    if let Some(database) = &cli.database {
        sections.push(wcleaner_diagnostics::operation_history_section_from_store(
            database,
            cli.operation_history_limit,
        )?);
    }
    let input = DiagnosticInput {
        export_id,
        generated_epoch_seconds,
        application: DiagnosticApplication {
            name: "wcleaner".into(),
            version: cli
                .application_version
                .clone()
                .unwrap_or_else(|| env!("CARGO_PKG_VERSION").to_string()),
            commit: option_env!("WCLEANER_COMMIT").map(str::to_string),
        },
        system: collect_system(&cli),
        user_names: configured_user_names(),
        sections,
    };
    let prepared = prepare_export(input)?;
    println!("{}", prepared.review_text);
    eprintln!(
        "\nType EXPORT to write exactly these reviewed bytes to {}. Any other input cancels without writing.",
        cli.output.display()
    );
    let mut confirmation = String::new();
    std::io::stdin().read_line(&mut confirmation)?;
    if confirmation.trim() != "EXPORT" {
        return Err("diagnostic export cancelled; nothing was written".into());
    }
    write_approved_export(&cli.output, &prepared, &prepared.approval())?;
    eprintln!(
        "wrote reviewed diagnostic export to {}",
        cli.output.display()
    );
    Ok(())
}

fn collect_system(cli: &Cli) -> DiagnosticSystem {
    let detected = detect_windows_system();
    DiagnosticSystem {
        os_product: cli
            .os_product
            .clone()
            .or_else(|| detected.as_ref().map(|system| system.os_product.clone()))
            .unwrap_or_else(|| std::env::var("OS").unwrap_or_else(|_| "unknown".into())),
        os_version: cli
            .os_version
            .clone()
            .or_else(|| detected.as_ref().map(|system| system.os_version.clone()))
            .unwrap_or_else(|| "unknown".into()),
        os_build: cli
            .os_build
            .or_else(|| detected.as_ref().map(|system| system.os_build))
            .unwrap_or(0),
        architecture: cli
            .architecture
            .clone()
            .unwrap_or_else(|| std::env::consts::ARCH.to_string()),
        machine_name: std::env::var("COMPUTERNAME").ok(),
    }
}

fn detect_windows_system() -> Option<DiagnosticSystem> {
    let output = Command::new("powershell.exe")
        .args([
            "-NoProfile",
            "-NonInteractive",
            "-Command",
            "Get-CimInstance Win32_OperatingSystem | Select-Object Caption,Version,BuildNumber | ConvertTo-Json -Compress",
        ])
        .output()
        .ok()?;
    if !output.status.success() {
        return None;
    }
    let value: Value = serde_json::from_slice(&output.stdout).ok()?;
    Some(DiagnosticSystem {
        os_product: value.get("Caption")?.as_str()?.to_string(),
        os_version: value.get("Version")?.as_str()?.to_string(),
        os_build: value.get("BuildNumber")?.as_str()?.parse().ok()?,
        architecture: std::env::consts::ARCH.to_string(),
        machine_name: std::env::var("COMPUTERNAME").ok(),
    })
}

fn configured_user_names() -> Vec<String> {
    let mut names = Vec::new();
    for variable in ["USERNAME", "USER"] {
        if let Ok(name) = std::env::var(variable)
            && !name.trim().is_empty()
            && !names.contains(&name)
        {
            names.push(name);
        }
    }
    if let Ok(profile) = std::env::var("USERPROFILE")
        && let Some(name) = profile
            .replace('/', "\\")
            .rsplit('\\')
            .next()
            .map(str::to_string)
        && !name.trim().is_empty()
        && !names.contains(&name)
    {
        names.push(name);
    }
    names
}
