//! WC-73 installer lifecycle measurements. The evaluator never executes an installer.
use std::collections::BTreeSet;
use std::fmt::Write as _;

use serde::{Deserialize, Serialize};

use super::{Architecture, EvidenceRecord, markdown_escape};

const REQUIRED_SHELL_KEY_PATHS: &[&str] = &[
    r"HKCU\Software\Classes\*\shell\WCleaner.ForcedScan",
    r"HKCU\Software\Classes\Directory\shell\WCleaner.ForcedScan",
    r"HKCU\Software\Classes\exefile\shell\WCleaner.MonitorInstaller",
];

const REQUIRED_STEPS: &[&str] = &[
    "validate inputs and MSI database authoring",
    "preflight clean disposable state",
    "create synthetic backup-retention sentinel",
    "create valid synthetic settings",
    "install older MSI",
    "verify older installation",
    "register shell integration",
    "create real registry-hive backup",
    "upgrade to newer MSI",
    "verify upgraded installation and retention",
    "repair newer installation",
    "verify repaired installation",
    "uninstall newer MSI",
    "verify removal, retention, and no orphan process",
];

#[derive(Clone, Debug, Eq, PartialEq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct InstallerLifecycle {
    pub schema: u32,
    pub generated_utc: String,
    pub duration_ms: u64,
    pub os: String,
    pub os_build: u32,
    pub architecture: String,
    pub plan_only: bool,
    pub older_msi: InstallerLifecycleMsi,
    pub newer_msi: InstallerLifecycleMsi,
    pub install_dir: String,
    pub sentinel_path: String,
    pub sentinel_sha256: String,
    pub settings_sha256: String,
    pub settings_roundtrip_after_install: bool,
    pub settings_roundtrip_after_upgrade: bool,
    pub settings_roundtrip_after_repair: bool,
    pub shell_integration_key_paths: Vec<String>,
    pub shell_integration_registration_verified: bool,
    pub shell_integration_upgrade_preserved: bool,
    pub shell_integration_repair_preserved: bool,
    pub shell_integration_absent_after_uninstall: bool,
    pub hive_backup_id: String,
    pub hive_backup_manifest_sha256: String,
    pub hive_backup_artifact_count: u64,
    pub steps: Vec<InstallerLifecycleStep>,
    pub failures: Vec<String>,
    pub cleanup: Vec<String>,
}

#[derive(Clone, Debug, Eq, PartialEq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct InstallerLifecycleMsi {
    pub path: String,
    pub version: String,
    pub sha256: String,
    pub signature: Option<InstallerLifecycleSignature>,
}

#[derive(Clone, Debug, Eq, PartialEq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct InstallerLifecycleSignature {
    pub status: String,
    pub status_message: String,
    pub signer_thumbprint: String,
    pub signer_subject: String,
}

#[derive(Clone, Debug, Eq, PartialEq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct InstallerLifecycleStep {
    pub name: String,
    pub status: String,
    pub details: String,
}

fn blank(value: &str) -> bool {
    value.trim().is_empty()
}

fn hex_len(value: &str, len: usize) -> bool {
    value.len() == len && value.bytes().all(|byte| byte.is_ascii_hexdigit())
}

fn numeric_version(value: &str) -> Option<(u64, u64, u64)> {
    let parts = value
        .split('.')
        .map(str::parse::<u64>)
        .collect::<Result<Vec<_>, _>>()
        .ok()?;
    if parts.len() == 3 {
        Some((parts[0], parts[1], parts[2]))
    } else {
        None
    }
}

fn validate_msi(label: &str, msi: &InstallerLifecycleMsi) -> Result<(), String> {
    if blank(&msi.path) || numeric_version(&msi.version).is_none() || !hex_len(&msi.sha256, 64) {
        return Err(format!(
            "WC-73 {label} MSI requires a path, numeric three-part version, and SHA-256"
        ));
    }
    let signature = msi
        .signature
        .as_ref()
        .ok_or_else(|| format!("WC-73 {label} MSI lacks Authenticode signature evidence"))?;
    if signature.status != "Valid"
        || !hex_len(&signature.signer_thumbprint, 40)
        || blank(&signature.signer_subject)
    {
        return Err(format!(
            "WC-73 {label} MSI must have a valid signature with signer identity evidence"
        ));
    }
    Ok(())
}

impl InstallerLifecycle {
    pub(super) fn validate(&self, record: &EvidenceRecord) -> Result<(), String> {
        if self.schema != 3 {
            return Err("WC-73 lifecycle evidence must use schema 3".into());
        }
        if blank(&self.generated_utc)
            || self.duration_ms == 0
            || blank(&self.os)
            || self.os_build == 0
            || blank(&self.install_dir)
            || blank(&self.sentinel_path)
        {
            return Err("WC-73 lifecycle evidence lacks platform, path, or timing identity".into());
        }
        if self.plan_only {
            return Err("WC-73 pass evidence cannot come from a plan-only harness run".into());
        }
        if self.architecture != "x64" {
            return Err("WC-73 currently requires x64 installer lifecycle evidence".into());
        }
        let observed = record.observed_platform.as_ref().ok_or_else(|| {
            "WC-73 lifecycle evidence must match an observed platform".to_string()
        })?;
        if observed.build_number != Some(u64::from(self.os_build))
            || observed.host_architecture != Architecture::X64
            || observed.process_architecture != Architecture::X64
            || observed.wow64
        {
            return Err(
                "WC-73 lifecycle OS build and x64 process/host identity must match the evidence record"
                    .into(),
            );
        }
        if !hex_len(&self.sentinel_sha256, 64)
            || !hex_len(&self.settings_sha256, 64)
            || !hex_len(&self.hive_backup_manifest_sha256, 64)
        {
            return Err(
                "WC-73 retention evidence requires SHA-256 sentinel, settings, and hive manifest hashes"
                    .into(),
            );
        }
        if !hex_len(&self.hive_backup_id, 16) || self.hive_backup_artifact_count == 0 {
            return Err(
                "WC-73 retention evidence requires a 16-hex hive backup ID and positive artifact count"
                    .into(),
            );
        }
        if !(self.settings_roundtrip_after_install
            && self.settings_roundtrip_after_upgrade
            && self.settings_roundtrip_after_repair)
        {
            return Err(
                "WC-73 settings evidence must round-trip after install, upgrade, and repair".into(),
            );
        }
        let shell_paths = self
            .shell_integration_key_paths
            .iter()
            .map(String::as_str)
            .collect::<BTreeSet<_>>();
        let expected_shell_paths = REQUIRED_SHELL_KEY_PATHS
            .iter()
            .copied()
            .collect::<BTreeSet<_>>();
        if self.shell_integration_key_paths.len() != REQUIRED_SHELL_KEY_PATHS.len()
            || shell_paths != expected_shell_paths
        {
            return Err(
                "WC-73 shell integration evidence must cover exactly the three registered HKCU verb keys"
                    .into(),
            );
        }
        if !(self.shell_integration_registration_verified
            && self.shell_integration_upgrade_preserved
            && self.shell_integration_repair_preserved
            && self.shell_integration_absent_after_uninstall)
        {
            return Err(
                "WC-73 shell integration evidence must verify registration, upgrade/repair preservation, and absence after uninstall"
                    .into(),
            );
        }
        validate_msi("older", &self.older_msi)?;
        validate_msi("newer", &self.newer_msi)?;
        let older = numeric_version(&self.older_msi.version).expect("validated older version");
        let newer = numeric_version(&self.newer_msi.version).expect("validated newer version");
        if older >= newer
            || self.older_msi.path == self.newer_msi.path
            || self.older_msi.sha256 == self.newer_msi.sha256
        {
            return Err(
                "WC-73 requires distinct older and newer MSI packages in ascending version order"
                    .into(),
            );
        }
        if !self.failures.is_empty() {
            return Err("WC-73 lifecycle evidence cannot contain harness failures".into());
        }
        if self
            .cleanup
            .iter()
            .any(|note| note.to_ascii_lowercase().contains("failed"))
        {
            return Err("WC-73 lifecycle evidence cannot contain failed cleanup".into());
        }
        if self.steps.is_empty()
            || self
                .steps
                .iter()
                .any(|step| blank(&step.name) || step.status != "pass")
        {
            return Err("WC-73 lifecycle steps must be named and pass".into());
        }
        let names = self
            .steps
            .iter()
            .map(|step| step.name.as_str())
            .collect::<Vec<_>>();
        if names.iter().collect::<BTreeSet<_>>().len() != names.len() {
            return Err("WC-73 lifecycle step names must not repeat".into());
        }
        let mut position = 0;
        for required in REQUIRED_STEPS {
            let found = names[position..]
                .iter()
                .position(|name| name == required)
                .ok_or_else(|| {
                    format!("WC-73 lifecycle step `{required}` is missing or out of order")
                })?;
            position += found + 1;
        }
        Ok(())
    }

    pub(super) fn render(&self, platform: &str, output: &mut String) {
        writeln!(
            output,
            "\n## Installer lifecycle comparison: {}\n",
            markdown_escape(platform)
        )
        .unwrap();
        writeln!(
            output,
            "| Older MSI | Newer MSI | Duration (ms) | Required steps | Retention sentinel | Settings | Hive backup | Shell integration |"
        )
        .unwrap();
        writeln!(
            output,
            "| --- | --- | ---: | ---: | --- | --- | --- | --- |"
        )
        .unwrap();
        writeln!(
            output,
            "| {} | {} | {} | {}/{} | SHA-256 recorded | 3 round-trips, SHA-256 recorded | {} artifact(s), manifest SHA-256 recorded | {} verbs registered, preserved, absent after uninstall |",
            markdown_escape(&self.older_msi.version),
            markdown_escape(&self.newer_msi.version),
            self.duration_ms,
            REQUIRED_STEPS.len(),
            REQUIRED_STEPS.len(),
            self.hive_backup_artifact_count,
            self.shell_integration_key_paths.len(),
        )
        .unwrap();
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn signature() -> InstallerLifecycleSignature {
        InstallerLifecycleSignature {
            status: "Valid".into(),
            status_message: "Signature verified".into(),
            signer_thumbprint: "a".repeat(40),
            signer_subject: "CN=WCleaner Test".into(),
        }
    }

    fn msi(version: &str, byte: char) -> InstallerLifecycleMsi {
        InstallerLifecycleMsi {
            path: format!(r"C:\lab\wcleaner-{version}.msi"),
            version: version.into(),
            sha256: byte.to_string().repeat(64),
            signature: Some(signature()),
        }
    }

    fn lifecycle() -> InstallerLifecycle {
        InstallerLifecycle {
            schema: 3,
            generated_utc: "2026-12-16T00:00:00.0000000Z".into(),
            duration_ms: 1,
            os: "Microsoft Windows NT 10.0.20348.0".into(),
            os_build: 20348,
            architecture: "x64".into(),
            plan_only: false,
            older_msi: msi("0.2.0", 'a'),
            newer_msi: msi("0.2.1", 'b'),
            install_dir: r"C:\Program Files\WCleaner".into(),
            sentinel_path: r"C:\ProgramData\WCleaner\BackupVault\sentinel".into(),
            sentinel_sha256: "c".repeat(64),
            settings_sha256: "d".repeat(64),
            settings_roundtrip_after_install: true,
            settings_roundtrip_after_upgrade: true,
            settings_roundtrip_after_repair: true,
            shell_integration_key_paths: REQUIRED_SHELL_KEY_PATHS
                .iter()
                .map(|path| (*path).into())
                .collect(),
            shell_integration_registration_verified: true,
            shell_integration_upgrade_preserved: true,
            shell_integration_repair_preserved: true,
            shell_integration_absent_after_uninstall: true,
            hive_backup_id: "0123456789abcdef".into(),
            hive_backup_manifest_sha256: "e".repeat(64),
            hive_backup_artifact_count: 1,
            steps: REQUIRED_STEPS
                .iter()
                .map(|name| InstallerLifecycleStep {
                    name: (*name).into(),
                    status: "pass".into(),
                    details: String::new(),
                })
                .collect(),
            failures: Vec::new(),
            cleanup: Vec::new(),
        }
    }

    #[test]
    fn required_steps_are_unique() {
        assert_eq!(
            REQUIRED_STEPS.iter().collect::<BTreeSet<_>>().len(),
            REQUIRED_STEPS.len()
        );
    }

    #[test]
    fn valid_shape_passes_internal_validation() {
        let lifecycle = lifecycle();
        validate_msi("older", &lifecycle.older_msi).unwrap();
        validate_msi("newer", &lifecycle.newer_msi).unwrap();
        assert!(
            numeric_version(&lifecycle.older_msi.version)
                < numeric_version(&lifecycle.newer_msi.version)
        );
    }
}
