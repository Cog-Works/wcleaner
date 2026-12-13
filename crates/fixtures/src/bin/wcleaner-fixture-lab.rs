use std::path::PathBuf;

fn main() -> Result<(), Box<dyn std::error::Error>> {
    let mut args = std::env::args().skip(1);
    match args.next().as_deref() {
        Some("create") => {
            let root = required_path(args.next(), "create <root>")?;
            let manifest = wcleaner_fixtures::create_fixture_lab(&root)?;
            println!(
                "created fixture lab: {} packages, {} files, {} registry values",
                manifest.packages.len(),
                manifest.files.len(),
                manifest.registry.len()
            );
        }
        Some("reset") => {
            let root = required_path(args.next(), "reset <root>")?;
            let manifest = wcleaner_fixtures::reset_fixture_lab(&root)?;
            println!(
                "reset fixture lab: {} files restored to pristine state",
                manifest.pristine_snapshot.len()
            );
        }
        Some("delta") => {
            let reference = required_path(args.next(), "delta <reference> <candidate> <output>")?;
            let candidate = required_path(args.next(), "delta <reference> <candidate> <output>")?;
            let output = required_path(args.next(), "delta <reference> <candidate> <output>")?;
            let delta = wcleaner_fixtures::export_reference_candidate_delta(
                &reference, &candidate, &output,
            )?;
            println!(
                "delta: {} added, {} removed, {} modified, {} unchanged; protected control changes={}, shared runtime changes={}",
                delta.added,
                delta.removed,
                delta.modified,
                delta.unchanged,
                delta.protected_control_changes,
                delta.shared_runtime_changes
            );
        }
        _ => {
            eprintln!(
                "usage:\n  wcleaner-fixture-lab create <root>\n  wcleaner-fixture-lab reset <root>\n  wcleaner-fixture-lab delta <reference-root> <candidate-root> <output-json>"
            );
            std::process::exit(2);
        }
    }
    Ok(())
}

fn required_path(
    value: Option<String>,
    usage: &str,
) -> Result<PathBuf, Box<dyn std::error::Error>> {
    value
        .map(PathBuf::from)
        .ok_or_else(|| format!("missing path; usage: {usage}").into())
}
