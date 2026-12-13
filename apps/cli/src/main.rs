use anyhow::Context;
use clap::{Parser, Subcommand, ValueEnum};
use std::path::PathBuf;

#[derive(Parser)]
#[command(
    name = "wcleaner-cli",
    version,
    about = "WCleaner command line interface"
)]
struct Cli {
    #[command(subcommand)]
    command: Command,
}

#[derive(Subcommand)]
enum Command {
    Inventory {
        #[command(subcommand)]
        command: InventoryCommand,
    },
    Fixture {
        #[command(subcommand)]
        command: FixtureCommand,
    },
    Scan {
        #[command(subcommand)]
        command: ScanCommand,
    },
    Recover {
        #[command(subcommand)]
        command: RecoverCommand,
    },
}

#[derive(Subcommand)]
enum ScanCommand {
    Files {
        #[arg(long)]
        root: PathBuf,
        #[arg(long, value_enum, default_value_t = ScanLevel::Safe)]
        intensity: ScanLevel,
        #[arg(long, default_value_t = 8)]
        max_depth: usize,
        #[arg(long, default_value_t = 10_000)]
        max_entries: usize,
    },
    Registry {
        #[arg(long)]
        key: String,
        #[arg(long, value_enum, default_value_t = RegistryViewChoice::X64)]
        view: RegistryViewChoice,
        #[arg(long)]
        shared: bool,
        #[arg(long = "match")]
        match_terms: Vec<String>,
        #[arg(long, default_value_t = 8)]
        max_depth: usize,
        #[arg(long, default_value_t = 10_000)]
        max_entries: usize,
    },
}

#[derive(Clone, ValueEnum)]
enum RegistryViewChoice {
    X64,
    X86,
}

impl From<RegistryViewChoice> for wcleaner_core::RegistryView {
    fn from(value: RegistryViewChoice) -> Self {
        match value {
            RegistryViewChoice::X64 => Self::X64,
            RegistryViewChoice::X86 => Self::X86,
        }
    }
}

#[derive(Clone, ValueEnum)]
enum ScanLevel {
    Safe,
    Moderate,
    Advanced,
}

impl From<ScanLevel> for wcleaner_core::ScanIntensity {
    fn from(value: ScanLevel) -> Self {
        match value {
            ScanLevel::Safe => Self::Safe,
            ScanLevel::Moderate => Self::Moderate,
            ScanLevel::Advanced => Self::Advanced,
        }
    }
}

#[derive(Subcommand)]
enum RecoverCommand {
    Reconcile {
        #[arg(long)]
        database: PathBuf,
    },
}

#[derive(Subcommand)]
enum InventoryCommand {
    List {
        #[arg(long)]
        include_hidden: bool,
    },
    Export {
        #[arg(long, value_enum, default_value_t = ExportFormat::Json)]
        format: ExportFormat,
        #[arg(long)]
        output: PathBuf,
    },
}

#[derive(Subcommand)]
enum FixtureCommand {
    Create {
        #[arg(long)]
        root: PathBuf,
    },
}

#[derive(Clone, ValueEnum)]
enum ExportFormat {
    Json,
    Txt,
}

fn main() -> anyhow::Result<()> {
    tracing_subscriber::fmt()
        .with_env_filter(tracing_subscriber::EnvFilter::from_default_env())
        .init();
    let cli = Cli::parse();
    match cli.command {
        Command::Inventory {
            command: InventoryCommand::List { include_hidden },
        } => {
            let entries = wcleaner_windows::discover_desktop_installs()?;
            for entry in entries
                .iter()
                .filter(|entry| include_hidden || !entry.hidden)
            {
                println!(
                    "{}\t{}\t{}",
                    entry.display_name,
                    entry.version.as_deref().unwrap_or(""),
                    entry.publisher.as_deref().unwrap_or("")
                );
            }
        }
        Command::Inventory {
            command: InventoryCommand::Export { format, output },
        } => {
            let entries = wcleaner_windows::discover_desktop_installs()?;
            let contents = match format {
                ExportFormat::Json => serde_json::to_string_pretty(&entries)?,
                ExportFormat::Txt => entries
                    .iter()
                    .map(|entry| {
                        format!(
                            "{}\t{}\t{}\t{}",
                            entry.display_name,
                            entry.version.as_deref().unwrap_or(""),
                            entry.publisher.as_deref().unwrap_or(""),
                            entry.install_location.as_deref().unwrap_or("")
                        )
                    })
                    .collect::<Vec<_>>()
                    .join("\n"),
            };
            std::fs::write(&output, contents)
                .with_context(|| format!("failed to write {}", output.display()))?;
        }
        Command::Scan {
            command:
                ScanCommand::Files {
                    root,
                    intensity,
                    max_depth,
                    max_entries,
                },
        } => {
            let report = wcleaner_scanner::scan_file_roots(&wcleaner_scanner::FileScanOptions {
                roots: vec![wcleaner_scanner::FileScanRoot::owned_install_path(
                    &root,
                    "explicit CLI scan root",
                )],
                intensity: intensity.into(),
                custom_exclusions: vec![],
                max_depth,
                max_entries,
            });
            println!("{}", serde_json::to_string_pretty(&report)?);
        }
        Command::Scan {
            command:
                ScanCommand::Registry {
                    key,
                    view,
                    shared,
                    match_terms,
                    max_depth,
                    max_entries,
                },
        } => {
            let report = wcleaner_scanner::scan_registry_roots(
                &wcleaner_windows::WindowsRegistryProvider,
                &wcleaner_scanner::RegistryScanOptions {
                    roots: vec![wcleaner_scanner::RegistryScanRoot {
                        key_path: key,
                        view: view.into(),
                        evidence: vec![wcleaner_core::OwnershipEvidence {
                            kind: wcleaner_core::EvidenceKind::InstallPath,
                            detail: "explicit CLI registry scan root".into(),
                            confidence: wcleaner_core::Confidence::High,
                        }],
                        shared_key: shared,
                        match_terms,
                    }],
                    intensity: wcleaner_core::ScanIntensity::Safe,
                    custom_exclusions: vec![],
                    max_depth,
                    max_entries,
                    cancel_after_entries: None,
                },
            );
            println!("{}", serde_json::to_string_pretty(&report)?);
        }

        Command::Recover {
            command: RecoverCommand::Reconcile { database },
        } => {
            let mut store = wcleaner_storage::Store::open(&database)?;
            let now = std::time::SystemTime::now()
                .duration_since(std::time::UNIX_EPOCH)
                .map(|duration| duration.as_secs())
                .unwrap_or(0);
            let recovered = wcleaner_engine::reconcile_startup(&mut store, now)?;
            println!("{}", serde_json::to_string_pretty(&recovered)?);
        }
        Command::Fixture {
            command: FixtureCommand::Create { root },
        } => {
            let manifest = wcleaner_fixtures::create_file_fixture(&root)?;
            println!(
                "created {} fixture files under {}",
                manifest.files.len(),
                root.display()
            );
        }
    }
    Ok(())
}
