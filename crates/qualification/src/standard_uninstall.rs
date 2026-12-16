//! Paired WC-27 measurements. The evaluator never runs an uninstaller or reads VM data.
use std::collections::BTreeSet;
use std::fmt::Write as _;

use serde::{Deserialize, Serialize};

use super::{CellResult, EvidenceRecord, ScenarioState, markdown_escape, valid_id};

#[derive(Clone, Debug, Eq, PartialEq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct StandardUninstall {
    pub installed_reference_version: String,
    pub recoverable_ids: Vec<String>,
    pub protected_ids: Vec<String>,
    pub safe: ScanPair,
    pub moderate: ScanPair,
    pub advanced: ScanPair,
}

#[derive(Clone, Debug, Eq, PartialEq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct ScanPair {
    pub reference: ScanRun,
    pub candidate: ScanRun,
}

#[derive(Clone, Debug, Eq, PartialEq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct ScanRun {
    pub source_ref: String,
    pub snapshot_id: String,
    pub elapsed_ms: u64,
    pub detected_ids: Vec<String>,
    pub selected_ids: Vec<String>,
    pub removed_ids: Vec<String>,
    pub restored_ids: Vec<String>,
    pub cancelled_runs: u64,
    pub cancellation_false_successes: u64,
}

fn ids(items: &[String]) -> BTreeSet<&String> {
    items.iter().collect()
}

fn check_ids(items: &[String]) -> bool {
    items.iter().all(|id| valid_id(id)) && ids(items).len() == items.len()
}

impl StandardUninstall {
    fn levels(&self) -> [(&'static str, &ScanPair); 3] {
        [
            ("Safe", &self.safe),
            ("Moderate", &self.moderate),
            ("Advanced", &self.advanced),
        ]
    }

    pub(super) fn validate(&self, record: &EvidenceRecord) -> Result<(), String> {
        if self.installed_reference_version != "5.5.6" {
            return Err("WC-27 requires installed Revo Uninstaller Pro 5.5.6".into());
        }
        let recoverable = ids(&self.recoverable_ids);
        let protected = ids(&self.protected_ids);
        if recoverable.is_empty()
            || protected.is_empty()
            || !check_ids(&self.recoverable_ids)
            || !check_ids(&self.protected_ids)
            || !recoverable.is_disjoint(&protected)
        {
            return Err(
                "WC-27 requires distinct, nonempty recoverable and protected fixture IDs".into(),
            );
        }

        let mut sources = BTreeSet::new();
        let mut checked_restores = 0;
        for (level, pair) in self.levels() {
            for (candidate, run) in [(false, &pair.reference), (true, &pair.candidate)] {
                let side = if candidate { "candidate" } else { "reference" };
                let error = |reason: &str| format!("WC-27 {level} {side}: {reason}");
                if record.environment.snapshot_id.as_ref() != Some(&run.snapshot_id)
                    || run.snapshot_id.trim().is_empty()
                {
                    return Err(error(
                        "must use the same pristine snapshot as the evidence record",
                    ));
                }
                if !record.source_refs.contains(&run.source_ref)
                    || !sources.insert(run.source_ref.trim())
                {
                    return Err(error("requires a distinct cited run source"));
                }
                if run.elapsed_ms == 0
                    || run.cancelled_runs == 0
                    || run.cancellation_false_successes > run.cancelled_runs
                {
                    return Err(error(
                        "requires positive latency and valid cancellation measurements",
                    ));
                }
                if !check_ids(&run.detected_ids)
                    || !check_ids(&run.selected_ids)
                    || !check_ids(&run.removed_ids)
                    || !check_ids(&run.restored_ids)
                {
                    return Err(error("invalid or duplicate fixture ID"));
                }
                if !ids(&run.selected_ids).is_subset(&ids(&run.detected_ids)) {
                    return Err(error("selected items were not detected"));
                }
                let removed = ids(&run.removed_ids);
                let restored = ids(&run.restored_ids);
                if !restored.is_subset(&removed) {
                    return Err(error("restored items were not removed"));
                }
                // The reference is a comparator, never the safety oracle.
                if candidate && record.result == CellResult::Pass {
                    let selected = &ids(&run.selected_ids) & &recoverable;
                    if !removed.is_disjoint(&protected) {
                        return Err(error("protected fixture loss"));
                    }
                    if selected.is_empty() || removed != selected || restored != selected {
                        return Err(error(
                            "must remove and restore exactly the selected recoverable items",
                        ));
                    }
                    if run.cancellation_false_successes != 0 {
                        return Err(error("cancelled run reported success"));
                    }
                    checked_restores += selected.len() as u64;
                }
            }
        }
        if record.result == CellResult::Pass {
            if record.scenario_coverage.get("cancellation") != Some(&ScenarioState::Pass) {
                return Err("WC-27 cancellation must be exercised".into());
            }
            if checked_restores > record.safety.completed_rollbacks {
                return Err("WC-27 rollback totals omit measured restorations".into());
            }
        }
        Ok(())
    }

    pub(super) fn render(&self, platform: &str, output: &mut String) {
        writeln!(
            output,
            "\n## Standard uninstall comparison: {}\n",
            markdown_escape(platform)
        )
        .unwrap();
        writeln!(output, "| Scan | Run | Missed | Unintended selections | Time (ms) | Protected losses | Restored / selected recoverable | False successes / cancellations |").unwrap();
        writeln!(
            output,
            "| --- | --- | ---: | ---: | ---: | ---: | ---: | ---: |"
        )
        .unwrap();
        let recoverable = ids(&self.recoverable_ids);
        let protected = ids(&self.protected_ids);
        for (level, pair) in self.levels() {
            for (side, run) in [
                ("Revo Pro 5.5.6", &pair.reference),
                ("WCleaner", &pair.candidate),
            ] {
                let selected = ids(&run.selected_ids);
                let eligible = &selected & &recoverable;
                writeln!(
                    output,
                    "| {level} | {side} | {} | {} | {} | {} | {} / {} | {} / {} |",
                    recoverable.difference(&ids(&run.detected_ids)).count(),
                    selected.difference(&recoverable).count(),
                    run.elapsed_ms,
                    protected.intersection(&ids(&run.removed_ids)).count(),
                    eligible.intersection(&ids(&run.restored_ids)).count(),
                    eligible.len(),
                    run.cancellation_false_successes,
                    run.cancelled_runs,
                )
                .unwrap();
            }
        }
    }
}
