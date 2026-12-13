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
