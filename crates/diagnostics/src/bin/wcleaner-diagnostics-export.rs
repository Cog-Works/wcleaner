use std::path::PathBuf;
use std::time::{SystemTime, UNIX_EPOCH};

use clap::Parser;
use wcleaner_diagnostics::{
    DiagnosticApplication, DiagnosticInput, DiagnosticSection, DiagnosticSystem,
    configured_user_names, local_system_identity, prepare_export, write_approved_export,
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
    let approval = wcleaner_diagnostics::review_in_terminal(&prepared, &cli.output)?
        .ok_or("diagnostic export cancelled; nothing was written")?;
    write_approved_export(&cli.output, &prepared, &approval)?;
    eprintln!(
        "wrote reviewed diagnostic export to {}",
        cli.output.display()
    );
    Ok(())
}

fn collect_system(cli: &Cli) -> DiagnosticSystem {
    let detected = local_system_identity();
    DiagnosticSystem {
        os_product: cli.os_product.clone().unwrap_or(detected.os_product),
        os_version: cli.os_version.clone().unwrap_or(detected.os_version),
        os_build: cli.os_build.unwrap_or(detected.os_build),
        architecture: cli.architecture.clone().unwrap_or(detected.architecture),
        machine_name: detected.machine_name,
    }
}
