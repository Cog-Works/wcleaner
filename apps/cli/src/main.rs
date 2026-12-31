mod catalog_evidence;
mod inventory_aliases;

use anyhow::Context;
use clap::{Parser, Subcommand, ValueEnum};
use std::path::PathBuf;
use wcleaner_core::update::{UPDATE_JOURNAL_FINGERPRINT_MARKER, UpdateRecoveryNotice};
use wcleaner_engine::traced::{
    plan_traced_uninstall, reconcile_traced_targets, sort_traced_targets_deepest_first,
};

#[derive(Parser)]
#[command(
    name = "wcleaner-cli",
    version,
    about = "WCleaner command line interface",
    after_help = "Inventory: /m <pattern> [/i] [/u] [/p]  (see inventory list --help)\nExport: /export <path> /all|/traced /txt|/html|/xls"
)]
struct Cli {
    #[command(subcommand)]
    command: Command,
}

#[derive(Subcommand)]
enum Command {
    Hunter {
        #[command(subcommand)]
        command: HunterCommand,
    },
    Inventory {
        #[command(subcommand)]
        command: InventoryCommand,
    },
    Uninstall {
        #[command(subcommand)]
        command: UninstallCommand,
    },
    Browser {
        #[command(subcommand)]
        command: BrowserCommand,
    },
    Backup {
        #[command(subcommand)]
        command: BackupCommand,
    },
    Tools {
        #[command(subcommand)]
        command: ToolsCommand,
    },
    Settings {
        #[command(subcommand)]
        command: SettingsCommand,
    },
    Catalog {
        #[command(subcommand)]
        command: CatalogCommand,
    },

    Update {
        #[command(subcommand)]
        command: UpdateCommand,
    },
    Diagnostics {
        #[command(subcommand)]
        command: DiagnosticsCommand,
    },
    /// Look up contextual help topics by id, module, or free-text search.
    Topics {
        /// Topic id or search text; omit to list all topics.
        query: Option<String>,
        /// Print the full Markdown document for a single matched topic.
        #[arg(long)]
        full: bool,
    },
    Autoruns {
        #[command(subcommand)]
        command: AutorunsCommand,
    },
    WindowsApps {
        #[command(subcommand)]
        command: WindowsAppsCommand,
    },
    ShellIntegration {
        #[command(subcommand)]
        command: ShellIntegrationCommand,
    },
    Fixture {
        #[command(subcommand)]
        command: FixtureCommand,
    },
    Trace {
        #[command(subcommand)]
        command: TraceCommand,
    },
    Scan {
        #[command(subcommand)]
        command: ScanCommand,
    },
    Junk {
        #[command(subcommand)]
        command: JunkCommand,
    },
    Recover {
        #[command(subcommand)]
        command: RecoverCommand,
    },
    History {
        #[command(subcommand)]
        command: HistoryCommand,
    },
    WindowsHistory {
        #[command(subcommand)]
        command: PrivacyHistoryCommand,
    },
    OfficeHistory {
        #[command(subcommand)]
        command: PrivacyHistoryCommand,
    },
    Wipe {
        #[command(subcommand)]
        command: WipeCommand,
    },
    /// Launch the floating application picker in the unelevated desktop process.
    Picker {
        /// Test/support override for the desktop executable path.
        #[arg(long, hide = true, value_name = "PATH")]
        desktop_path: Option<PathBuf>,
    },
    SecureDelete {
        #[arg(long)]
        path: PathBuf,
        #[arg(long, default_value_t = 1)]
        passes: u8,
        #[arg(long)]
        confirm_irreversible: bool,
        #[arg(long)]
        allow_user_data: bool,
        #[arg(long)]
        scan_only: bool,
        #[arg(long)]
        approval_fingerprint: Option<String>,
        #[arg(long, default_value_os_t = default_history_database())]
        database: PathBuf,
    },
}

#[derive(Subcommand)]
enum ShellIntegrationCommand {
    Status,
    Register {
        #[arg(long)]
        approve: bool,
    },
    Unregister {
        #[arg(long)]
        approve: bool,
    },
}

#[derive(Subcommand)]
enum WindowsAppsCommand {
    List {
        #[arg(long = "match")]
        match_patterns: Vec<String>,
        #[arg(long, hide = true)]
        inventory_fixture: Option<PathBuf>,
    },
    Inventory {
        #[arg(long = "user-sid")]
        user_sids: Vec<String>,
        #[arg(long)]
        all_users: bool,
        #[arg(long)]
        include_provisioned: bool,
        #[arg(long, hide = true)]
        inventory_fixture: Option<PathBuf>,
    },
    CompareAccounts {
        #[arg(long)]
        left_user_sid: String,
        #[arg(long)]
        right_user_sid: String,
        #[arg(long, hide = true)]
        inventory_fixture: Option<PathBuf>,
    },
    Export {
        #[arg(long = "match")]
        match_patterns: Vec<String>,
        #[arg(long, value_enum, default_value_t = InventoryOutputFormat::Json)]
        format: InventoryOutputFormat,
        #[arg(long)]
        output: PathBuf,
        #[arg(long, default_value_t = 0)]
        offset: usize,
        #[arg(long)]
        limit: Option<usize>,
        #[arg(long, hide = true)]
        inventory_fixture: Option<PathBuf>,
    },
    PlanReset {
        #[arg(long, required = true)]
        package_full_name: Vec<String>,
        #[arg(long, hide = true, value_name = "PATH")]
        inventory_fixture: Option<PathBuf>,
    },
    PlanRemove {
        #[arg(
            long,
            required_unless_present = "package_name",
            conflicts_with = "package_name"
        )]
        package_full_name: Vec<String>,
        /// Exact package display name as shown in inventory. Repeat for a batch.
        #[arg(long = "package-name")]
        package_name: Vec<String>,
        #[arg(long)]
        all_users: bool,
        #[arg(long, hide = true, value_name = "PATH")]
        inventory_fixture: Option<PathBuf>,
    },
    Reset {
        #[arg(long, required = true)]
        package_full_name: Vec<String>,
        #[arg(long)]
        approve: bool,
        #[arg(long)]
        confirm_data_loss: bool,
        #[arg(long, hide = true, value_name = "PATH")]
        inventory_fixture: Option<PathBuf>,
        #[arg(long, default_value_os_t = default_history_database())]
        database: PathBuf,
    },
    Remove {
        #[arg(
            long,
            required_unless_present = "package_name",
            conflicts_with = "package_name"
        )]
        package_full_name: Vec<String>,
        /// Exact package display name as shown in inventory. Repeat for a batch.
        #[arg(long = "package-name")]
        package_name: Vec<String>,
        #[arg(long)]
        approve: bool,
        #[arg(long)]
        all_users: bool,
        #[arg(long)]
        confirm_all_users: bool,
        #[arg(long)]
        scan_leftovers: bool,
        #[arg(long, hide = true, value_name = "PATH")]
        inventory_fixture: Option<PathBuf>,
        #[arg(long, default_value_os_t = default_history_database())]
        database: PathBuf,
    },
}

#[derive(Subcommand)]
enum AutorunsCommand {
    List {
        #[arg(long = "match")]
        match_patterns: Vec<String>,
    },
    Services {
        #[arg(long = "match")]
        match_patterns: Vec<String>,
    },
    Tasks {
        #[arg(long = "match")]
        match_patterns: Vec<String>,
    },
    SetEnabled {
        #[arg(long)]
        id: String,
        #[arg(long, required_unless_present = "disable", conflicts_with = "disable")]
        enable: bool,
        #[arg(long)]
        disable: bool,
        #[arg(long)]
        approve: bool,
        #[arg(long, default_value_os_t = default_history_database())]
        database: PathBuf,
    },
    Add {
        #[arg(long)]
        name: String,
        #[arg(long)]
        command: String,
        #[arg(long)]
        machine: bool,
        #[arg(long)]
        x86: bool,
        #[arg(long)]
        run_once: bool,
        #[arg(long)]
        approve: bool,
        #[arg(long, default_value_os_t = default_history_database())]
        database: PathBuf,
    },
    Remove {
        #[arg(long)]
        id: String,
        #[arg(long)]
        approve: bool,
        #[arg(long, default_value_os_t = default_history_database())]
        database: PathBuf,
    },
    ServiceSetStartType {
        #[arg(long)]
        name: String,
        #[arg(long, value_enum)]
        start_type: ServiceStartTypeArg,
        #[arg(long)]
        approve: bool,
        #[arg(long, default_value_os_t = default_history_database())]
        database: PathBuf,
    },
    TaskSetEnabled {
        #[arg(long)]
        path: String,
        #[arg(long)]
        name: String,
        #[arg(long, required_unless_present = "disable", conflicts_with = "disable")]
        enable: bool,
        #[arg(long)]
        disable: bool,
        #[arg(long)]
        approve: bool,
        #[arg(long, default_value_os_t = default_history_database())]
        database: PathBuf,
    },
    TaskRemove {
        #[arg(long, default_value = "\\")]
        path: String,
        #[arg(long)]
        name: String,
        #[arg(long)]
        approve: bool,
        #[arg(long, default_value_os_t = default_history_database())]
        database: PathBuf,
    },
    ServiceRemove {
        #[arg(long)]
        name: String,
        #[arg(long)]
        approve: bool,
        #[arg(long, default_value_os_t = default_history_database())]
        database: PathBuf,
    },
    ServiceAdd {
        #[arg(long)]
        name: String,
        #[arg(long)]
        display_name: String,
        #[arg(long)]
        binary_path: String,
        #[arg(long, value_enum, default_value_t = ServiceStartTypeArg::Manual)]
        start_type: ServiceStartTypeArg,
        #[arg(long)]
        approve: bool,
        #[arg(long, default_value_os_t = default_history_database())]
        database: PathBuf,
    },
    TaskAdd {
        #[arg(long, default_value = "\\")]
        path: String,
        #[arg(long)]
        name: String,
        #[arg(long)]
        program: String,
        #[arg(long, default_value = "")]
        arguments: String,
        #[arg(long)]
        approve: bool,
        #[arg(long, default_value_os_t = default_history_database())]
        database: PathBuf,
    },
    StartupFolderAdd {
        #[arg(long)]
        name: String,
        #[arg(long)]
        target_path: String,
        #[arg(long, default_value = "")]
        arguments: String,
        #[arg(long)]
        approve: bool,
        #[arg(long, default_value_os_t = default_history_database())]
        database: PathBuf,
    },
}

#[derive(Clone, ValueEnum)]
enum ServiceStartTypeArg {
    Automatic,
    Manual,
    Disabled,
}

impl ServiceStartTypeArg {
    fn as_u32(&self) -> u32 {
        match self {
            Self::Automatic => wcleaner_windows::SERVICE_START_TYPE_AUTOMATIC,
            Self::Manual => wcleaner_windows::SERVICE_START_TYPE_MANUAL,
            Self::Disabled => wcleaner_windows::SERVICE_START_TYPE_DISABLED,
        }
    }
}

#[derive(Subcommand)]
enum CatalogCommand {
    /// Search the locally cached signed catalog for trace logs matching an
    /// installed program. Purely offline: never touches the network. Fails
    /// closed with a clear error when no signed cache is present.
    Search {
        /// Display name of the installed program.
        #[arg(long)]
        name: String,

        /// Optional installed version string.
        #[arg(long)]
        version: Option<String>,

        /// Optional installed locale such as en-US.
        #[arg(long)]
        locale: Option<String>,

        /// Optional installed product identifier.
        #[arg(long)]
        product_id: Option<String>,

        /// Optional architecture token: x64, x86, arm64.
        #[arg(long)]
        architecture: Option<String>,

        /// Local trace library included as advisory local-log evidence.
        #[arg(long, default_value_os_t = default_trace_library_root())]
        trace_library: PathBuf,
    },

    /// Download the newest signed catalog from the configured mirrors into
    /// the offline cache. Signature, expiry, and rollback validation happen
    /// before installation; a failed refresh never damages the existing
    /// usable cache. Offline use is unaffected by refresh failure.
    Refresh {
        /// Path to the validated transport config JSON with https mirrors.
        #[arg(long)]
        config: String,
    },
}

#[derive(Subcommand)]
enum DiagnosticsCommand {
    /// Prepare a redacted diagnostic export for review and write it locally.
    /// Never uploads anything; the operator reviews the exact bytes first.
    Export {
        #[arg(long)]
        output: PathBuf,
        /// In an interactive terminal, type EXPORT after reviewing the exact preview.
        #[arg(long)]
        confirm_reviewed: bool,
        /// Read this existing history database instead of the default.
        #[arg(long)]
        database: Option<PathBuf>,
    },
}

#[derive(Subcommand)]
enum UpdateCommand {
    /// Check for product updates against a signed manifest. Never affects
    /// offline use; network or manifest failures are reported, never fatal.
    Check {
        /// Manifest source: a local file path or an https URL.
        #[arg(long)]
        manifest: String,

        /// Expected signer certificate thumbprint (40 hex chars). Required
        /// until release signing infrastructure ships a baked-in pin.
        #[arg(long)]
        signer_thumbprint: String,

        /// Key id of the pinned update signing key. Required with
        /// --update-verifying-key when the manifest is a signed wrapper;
        /// bare unsigned manifests are rejected unless explicitly allowed.
        #[arg(long)]
        update_key_id: Option<String>,

        /// Pinned ed25519 verifying key hex for update manifests.
        #[arg(long)]
        update_verifying_key: Option<String>,

        /// Accept a bare unsigned manifest. Never acceptable in production:
        /// unsigned manifests are attacker-replaceable metadata.
        #[arg(long)]
        allow_unsigned_manifest: bool,
    },

    /// Download the selected update package into the local staging directory
    /// and verify size and SHA-256 before it can ever be applied. Verification
    /// failure deletes the staged bytes; nothing is executed.
    Download {
        /// Manifest source: a local file path or an https URL.
        #[arg(long)]
        manifest: String,

        /// Expected signer certificate thumbprint (40 hex chars).
        #[arg(long)]
        signer_thumbprint: String,

        /// Key id of the pinned update signing key.
        #[arg(long)]
        update_key_id: Option<String>,

        /// Pinned ed25519 verifying key hex for update manifests.
        #[arg(long)]
        update_verifying_key: Option<String>,

        /// Accept a bare unsigned manifest. Never acceptable in production.
        #[arg(long)]
        allow_unsigned_manifest: bool,
    },

    /// Apply a previously staged and verified update package. The staged
    /// bytes are re-hashed before execution so a tampered staging file can
    /// never run. A journal entry is written before launch so an interrupted
    /// upgrade is detectable on next start. Requires --confirm because this
    /// replaces the running product installation.
    Apply {
        /// Path to the staged package produced by `update download`.
        #[arg(long)]
        staged_package: String,

        /// Expected version recorded at staging time.
        #[arg(long)]
        expected_version: String,

        /// Expected SHA-256 recorded at staging time.
        #[arg(long)]
        expected_sha256: String,

        /// Explicit confirmation. Required.
        #[arg(long)]
        confirm: bool,

        /// Silent update mode: pass the platform-standard silent switches
        /// to MSI or NSIS-style installers instead of interactive launch.
        #[arg(long)]
        silent: bool,

        /// Expected Authenticode signer thumbprint (40 hex). The staged
        /// binary is verified with the platform trust runtime immediately
        /// before execution: unsigned, tampered, untrusted, or wrong-signer
        /// packages are never executed. This is the real signer check, not
        /// metadata filtering.
        #[arg(long)]
        signer_thumbprint: String,
    },

    /// Inspect the update journal for interrupted upgrades and report the
    /// recovery state. With --restore --confirm, restores the pre-upgrade
    /// installation snapshot recorded in the journal.
    Recover {
        /// Restore the pre-upgrade installation snapshot. Requires --confirm.
        #[arg(long)]
        restore: bool,

        /// Explicit confirmation for restoration.
        #[arg(long)]
        confirm: bool,
    },

    /// Mark a successful upgrade complete. Installer contract: the final step
    /// of a successful update invokes this verb from the NEW version. It is the
    /// only writer of the completion marker: version equality alone never
    /// completes an upgrade because an interrupted installer can leave the
    /// version string matching with payload files missing.
    Complete {},

    /// Enable, disable, or inspect the scheduled update check registered in
    /// Windows Task Scheduler. Enabling requires an https manifest URL, which
    /// is persisted in validated settings as the consent record.
    Schedule {
        /// enable, disable, or status
        #[arg(value_parser = ["enable", "disable", "status"])]
        action: String,

        /// https update manifest URL; required for enable.
        #[arg(long)]
        manifest: Option<String>,

        /// Expected signer certificate thumbprint (40 hex) for update
        /// packages; required for enable so scheduled checks verify the
        /// exact signer the operator approved, never metadata alone.
        #[arg(long)]
        signer_thumbprint: Option<String>,

        /// Key id of the pinned ed25519 update-manifest signing key. Required
        /// for enable unless already present in validated settings.
        #[arg(long)]
        update_key_id: Option<String>,

        /// Pinned ed25519 verifying key hex for signed update manifests.
        /// Required for enable unless already present in validated settings.
        #[arg(long)]
        update_verifying_key: Option<String>,
    },

    /// Reference-compatible `/update /silent` surface. Uses only signed,
    /// pinned update settings; the explicit invocation is one-shot destructive consent.
    #[command(hide = true)]
    CompatibilitySilent {},

    /// Entry point used by the Windows scheduled task. Reads the manifest
    /// URL and signer thumbprint from validated settings and performs the
    /// check. Never prints interactive prompts; failures exit non-zero but
    /// never affect offline use.
    RunScheduled {},

    /// Producer-side: sign an update manifest with an ed25519 seed, or print
    /// the verifying key for a seed with --print-verifying-key. The seed is
    /// signing infrastructure and must never ship with the client.
    SignManifest {
        /// Bare manifest JSON file to sign.
        #[arg(long)]
        manifest: Option<String>,

        /// File containing the 32-byte ed25519 seed hex.
        #[arg(long)]
        signing_key_file: String,

        /// Key id embedded in the signed wrapper.
        #[arg(long)]
        key_id: Option<String>,

        /// Only print the verifying key hex for the seed.
        #[arg(long)]
        print_verifying_key: bool,
    },
}

#[derive(Subcommand)]
enum SettingsCommand {
    /// Print the effective UI settings (validated).
    Show,

    /// Export settings to a JSON file for backup or transfer.
    Export { path: String },

    /// Import settings from a JSON file. The schema contains no approval or
    /// consent fields, so imported preferences can never grant prior consent;
    /// invalid documents are rejected without touching existing settings.
    Import { path: String },
}

#[derive(Clone, Copy, Debug, Eq, PartialEq, ValueEnum)]
enum CheckDiskModeArg {
    /// chkdsk without /f or /r; reports volume status without repairing it.
    ReadOnly,
    /// chkdsk <volume> /f; requires an explicit drive letter and state-change confirmation.
    Repair,
    /// chkdsk <volume> /r; includes repair and scans for bad sectors.
    #[value(name = "repair-scan-bad-sectors")]
    RepairScanBadSectors,
}

impl From<CheckDiskModeArg> for wcleaner_core::windows_tools::CheckDiskMode {
    fn from(value: CheckDiskModeArg) -> Self {
        match value {
            CheckDiskModeArg::ReadOnly => Self::ReadOnly,
            CheckDiskModeArg::Repair => Self::Repair,
            CheckDiskModeArg::RepairScanBadSectors => Self::RepairScanBadSectors,
        }
    }
}

#[derive(Subcommand)]
enum ToolsCommand {
    /// Write the schema-versioned reference platform matrix. No tool is
    /// launched unless --probe/--probe-all explicitly requests launch evidence.
    Matrix {
        #[arg(long)]
        output: PathBuf,
        /// Probe-launch one selected reference tool id while generating the
        /// matrix. Repeatable. State-changing probes still require confirmation.
        #[arg(long = "probe")]
        probe_tool_ids: Vec<String>,
        /// Probe every reference tool. This is intended for disposable evidence
        /// VMs because it opens interactive tools and, with confirmation, repair tools.
        #[arg(long, conflicts_with = "probe_tool_ids")]
        probe_all: bool,
        #[arg(long)]
        confirm_state_change: bool,
        /// History database used to journal explicitly requested probe launches.
        #[arg(long, default_value_os_t = default_history_database())]
        database: PathBuf,
        /// Optional Check Disk drive letter (for example C:) used only when probing/launching check-disk.
        #[arg(long)]
        check_disk_volume: Option<String>,
        #[arg(long, value_enum, default_value_t = CheckDiskModeArg::ReadOnly)]
        check_disk_mode: CheckDiskModeArg,
    },
    List {
        #[arg(long = "match")]
        match_patterns: Vec<String>,
    },
    /// Show the complete catalog, help, availability, and launch semantics for one tool.
    Inspect {
        #[arg(long)]
        id: String,
    },
    Launch {
        #[arg(long)]
        id: String,
        #[arg(long)]
        confirm_state_change: bool,
        /// Validate and print the exact typed launch plan without starting a process.
        #[arg(long)]
        dry_run: bool,
        /// History database used to journal process-start evidence before launch.
        #[arg(long, default_value_os_t = default_history_database())]
        database: PathBuf,
        /// Optional Check Disk drive letter (for example C:). Repair modes require it.
        #[arg(long)]
        check_disk_volume: Option<String>,
        #[arg(long, value_enum, default_value_t = CheckDiskModeArg::ReadOnly)]
        check_disk_mode: CheckDiskModeArg,
    },
    /// Add a validated user-defined unelevated tool. The program must be an absolute .exe path.
    Add {
        #[arg(long)]
        id: String,
        #[arg(long)]
        name: String,
        #[arg(long)]
        program: String,
        /// One argument; repeat for multiple arguments. No shell parsing or expansion is used.
        #[arg(long = "arg")]
        arguments: Vec<String>,
        /// Mark the custom tool read-only. Without this flag it is treated as state-changing.
        #[arg(long)]
        read_only: bool,
        #[arg(long)]
        description: Option<String>,
    },
    /// Edit a user-defined tool. Ids are stable and cannot be edited.
    Edit {
        #[arg(long)]
        id: String,
        #[arg(long)]
        name: Option<String>,
        #[arg(long)]
        program: Option<String>,
        /// Replace all arguments when at least one --arg is supplied.
        #[arg(long = "arg", conflicts_with = "clear_args")]
        arguments: Vec<String>,
        #[arg(long)]
        clear_args: bool,
        #[arg(long, conflicts_with = "mark_state_changing")]
        mark_read_only: bool,
        #[arg(long)]
        mark_state_changing: bool,
        #[arg(long)]
        description: Option<String>,
    },
    /// Remove a user-defined tool definition. This does not uninstall or alter the target program.
    Remove {
        #[arg(long)]
        id: String,
        #[arg(long)]
        confirm: bool,
    },
}

#[derive(Subcommand)]
enum BackupCommand {
    ListFiles {
        #[arg(long)]
        vault: Option<PathBuf>,
    },
    ListRegistry {
        #[arg(long)]
        vault: Option<PathBuf>,
    },
    ListHives {
        #[arg(long)]
        vault: Option<PathBuf>,
    },
    CreateHives {
        #[arg(long)]
        vault: Option<PathBuf>,
        #[arg(long)]
        operation_id: String,
        #[arg(long)]
        hive: Vec<String>,
    },
    StorageInfo {
        #[arg(long)]
        vault: Option<PathBuf>,
    },
    OperationDetails {
        #[arg(long)]
        vault: Option<PathBuf>,
        #[arg(long, default_value_os_t = default_history_database())]
        database: PathBuf,
        #[arg(long)]
        operation_id: String,
        #[arg(long)]
        include_targets: bool,
    },
    RecoveryHelp {
        #[arg(long, default_value_os_t = default_history_database())]
        database: PathBuf,
    },
    /// Read-only operation rollback plan. Repeat --backup-id or --item-key to
    /// review a subset; omit both to review all incomplete recoverable backups.
    RollbackPlan {
        #[arg(long)]
        vault: Option<PathBuf>,
        #[arg(long, default_value_os_t = default_history_database())]
        database: PathBuf,
        #[arg(long)]
        operation_id: String,
        #[arg(long)]
        backup_id: Vec<String>,
        #[arg(long)]
        item_key: Vec<String>,
    },
    /// Restore selected recoverable file/registry leftover backups for one operation.
    /// Omit both --backup-id and --item-key to restore the remaining incomplete backup set. Vendor
    /// uninstaller or package changes are reported but never rolled back.
    Rollback {
        #[arg(long)]
        vault: Option<PathBuf>,
        #[arg(long, default_value_os_t = default_history_database())]
        database: PathBuf,
        #[arg(long)]
        operation_id: String,
        #[arg(long)]
        backup_id: Vec<String>,
        #[arg(long)]
        item_key: Vec<String>,
        #[arg(long)]
        confirm: bool,
    },
    VerifyFile {
        #[arg(long)]
        vault: Option<PathBuf>,
        #[arg(long)]
        backup_id: String,
    },
    VerifyRegistry {
        #[arg(long)]
        vault: Option<PathBuf>,
        #[arg(long)]
        backup_id: String,
    },
    VerifyHives {
        #[arg(long)]
        vault: Option<PathBuf>,
        #[arg(long)]
        backup_id: String,
    },
    RehearseHives {
        #[arg(long)]
        vault: Option<PathBuf>,
        #[arg(long)]
        backup_id: String,
        #[arg(long)]
        rehearsal_root: String,
    },
    RestoreFile {
        #[arg(long)]
        vault: Option<PathBuf>,
        #[arg(long)]
        backup_id: String,
        #[arg(long)]
        select: Vec<String>,
        #[arg(long)]
        preview: bool,
    },
    /// Restore a copy-only file backup (e.g. a places.sqlite backed up before
    /// row-level history cleanup) to its recorded source path after verification.
    /// Refuses to overwrite existing different data; the destination must be
    /// absent or byte-identical.
    RestoreCopy {
        #[arg(long)]
        vault: Option<PathBuf>,
        #[arg(long)]
        backup_id: String,
        /// Explicitly replace an existing differing destination after first
        /// creating a verified safety copy in the vault.
        #[arg(long)]
        replace: bool,
        /// Confirmation required with --replace.
        #[arg(long)]
        confirm: bool,
    },
    RestoreRegistry {
        #[arg(long)]
        vault: Option<PathBuf>,
        #[arg(long)]
        backup_id: String,
        #[arg(long)]
        select_value: Vec<String>,
    },
    PurgeOlderThan {
        #[arg(long)]
        vault: Option<PathBuf>,
        #[arg(long)]
        days: u64,
        #[arg(long)]
        confirm: bool,
        #[arg(long, default_value_os_t = default_history_database())]
        database: PathBuf,
    },
    PurgeFile {
        #[arg(long)]
        vault: Option<PathBuf>,
        #[arg(long)]
        backup_id: String,
        #[arg(long)]
        confirm: bool,
        #[arg(long, default_value_os_t = default_history_database())]
        database: PathBuf,
    },
    PurgeCopy {
        #[arg(long)]
        vault: Option<PathBuf>,
        #[arg(long)]
        backup_id: String,
        #[arg(long)]
        confirm: bool,
        #[arg(long, default_value_os_t = default_history_database())]
        database: PathBuf,
    },
    PurgeRegistry {
        #[arg(long)]
        vault: Option<PathBuf>,
        #[arg(long)]
        backup_id: String,
        #[arg(long)]
        confirm: bool,
        #[arg(long, default_value_os_t = default_history_database())]
        database: PathBuf,
    },
    PurgeHives {
        #[arg(long)]
        vault: Option<PathBuf>,
        #[arg(long)]
        backup_id: String,
        #[arg(long)]
        confirm: bool,
        #[arg(long, default_value_os_t = default_history_database())]
        database: PathBuf,
    },
}

fn files_byte_equal(left: &std::path::Path, right: &std::path::Path) -> bool {
    use std::io::Read as _;
    let (Ok(mut left_file), Ok(mut right_file)) =
        (std::fs::File::open(left), std::fs::File::open(right))
    else {
        return false;
    };
    let (Ok(left_meta), Ok(right_meta)) = (left_file.metadata(), right_file.metadata()) else {
        return false;
    };
    if left_meta.len() != right_meta.len() {
        return false;
    }
    let mut left_buffer = [0u8; 64 * 1024];
    let mut right_buffer = [0u8; 64 * 1024];
    loop {
        let left_read = match left_file.read(&mut left_buffer) {
            Ok(read) => read,
            Err(_) => return false,
        };
        let right_read = match right_file.read(&mut right_buffer) {
            Ok(read) => read,
            Err(_) => return false,
        };
        if left_read != right_read {
            return false;
        }
        if left_read == 0 {
            return true;
        }
        if left_buffer[..left_read] != right_buffer[..right_read] {
            return false;
        }
    }
}

fn cleanup_target_set_fingerprint(targets: &[wcleaner_core::CleanupTarget]) -> String {
    wcleaner_core::cleanup_target_set_fingerprint(targets)
}

fn require_reviewed_target_set(
    targets: &[wcleaner_core::CleanupTarget],
    approval_fingerprint: &str,
    operation_name: &str,
) -> anyhow::Result<()> {
    let actual_fingerprint = cleanup_target_set_fingerprint(targets);
    if approval_fingerprint != actual_fingerprint {
        return Err(approval_required(format!(
            "{operation_name} target set changed since review; rerun scan and pass the new approval fingerprint (expected {approval_fingerprint}, actual {actual_fingerprint})"
        )));
    }
    Ok(())
}

fn resolve_exact_store_apps(
    entries: &[wcleaner_windows::StoreAppEntry],
    package_full_names: &[String],
) -> anyhow::Result<Vec<wcleaner_windows::StoreAppEntry>> {
    let mut by_package =
        std::collections::HashMap::<&str, Vec<&wcleaner_windows::StoreAppEntry>>::new();
    for entry in entries {
        by_package
            .entry(entry.package_full_name.as_str())
            .or_default()
            .push(entry);
    }
    let mut seen = std::collections::BTreeSet::new();
    let mut selected = Vec::new();
    for package in package_full_names {
        if !seen.insert(package.clone()) {
            return Err(target_invalid(format!(
                "duplicate package identity in removal batch: {package}"
            )));
        }
        let empty = Vec::new();
        let matches = by_package.get(package.as_str()).unwrap_or(&empty);
        if matches.len() != 1 {
            return Err(target_invalid(format!(
                "package identity must resolve to exactly one package in the approved account scope, found {}: {package}",
                matches.len()
            )));
        }
        selected.push((*matches[0]).clone());
    }
    if selected.is_empty() {
        return Err(target_invalid("at least one package identity is required"));
    }
    Ok(selected)
}

fn resolve_store_app_package_full_names(
    entries: &[wcleaner_windows::StoreAppEntry],
    package_full_names: &[String],
    package_names: &[String],
) -> anyhow::Result<Vec<String>> {
    if package_names.is_empty() {
        return Ok(package_full_names.to_vec());
    }
    if !package_full_names.is_empty() {
        return Err(target_invalid(
            "use either exact package full names or exact package names, not both",
        ));
    }
    let mut seen_names = std::collections::BTreeSet::new();
    let mut resolved = Vec::new();
    for name in package_names {
        let normalized = name.to_ascii_lowercase();
        if !seen_names.insert(normalized) {
            return Err(target_invalid(format!(
                "duplicate exact package name in removal batch: {name}"
            )));
        }
        let matches = entries
            .iter()
            .filter(|entry| entry.name.eq_ignore_ascii_case(name))
            .collect::<Vec<_>>();
        if matches.len() != 1 {
            return Err(target_invalid(format!(
                "exact package name must resolve to exactly one package in the approved account scope, found {}: {name}",
                matches.len()
            )));
        }
        resolved.push(matches[0].package_full_name.clone());
    }
    Ok(resolved)
}

#[derive(Debug)]
struct AppRemovalSelection {
    entry: wcleaner_windows::StoreAppEntry,
    skip_reason: Option<String>,
}

fn resolve_removable_store_apps(
    entries: &[wcleaner_windows::StoreAppEntry],
    package_full_names: &[String],
) -> anyhow::Result<Vec<AppRemovalSelection>> {
    let mut removable = resolve_exact_store_apps(entries, package_full_names)?;
    let mut skipped = Vec::new();
    if removable.len() > 1 {
        // If a protected app stays installed, its dependencies must stay too.
        // Propagate that constraint before checking the executable batch.
        let mut required_by = std::collections::BTreeMap::new();
        loop {
            let before = removable.len();
            removable.retain(|entry| {
                let reason = wcleaner_windows::validate_store_app_removable(entry)
                    .err()
                    .or_else(|| {
                        required_by
                            .get(&entry.package_full_name)
                            .map(|name| format!("required by skipped package {name}"))
                    });
                let Some(reason) = reason else { return true };
                for dependency in &entry.dependencies {
                    required_by.insert(dependency.clone(), entry.package_full_name.clone());
                }
                skipped.push(AppRemovalSelection {
                    entry: entry.clone(),
                    skip_reason: Some(reason),
                });
                false
            });
            if removable.len() == before {
                break;
            }
        }
    }
    let ordered = wcleaner_windows::order_store_app_removal_batch(entries, &removable)
        .map_err(|error| target_invalid(format!("invalid package removal batch: {error}")))?;
    let approved_batch = ordered
        .iter()
        .map(|entry| entry.package_full_name.clone())
        .collect::<Vec<_>>();
    wcleaner_windows::validate_store_app_removal_batch_closure(entries, &approved_batch)
        .map_err(|error| target_invalid(format!("invalid package removal batch: {error}")))?;
    skipped.extend(ordered.into_iter().map(|entry| AppRemovalSelection {
        entry,
        skip_reason: None,
    }));
    Ok(skipped)
}

fn store_app_batch_target(selection: &AppRemovalSelection) -> wcleaner_core::CleanupTarget {
    let entry = &selection.entry;
    match &selection.skip_reason {
        None => wcleaner_windows::store_app_cleanup_target(entry),
        Some(reason) => wcleaner_core::CleanupTarget::StoreAppPackageSkipped {
            package_full_name: entry.package_full_name.clone(),
            expected_identity_sha256: wcleaner_windows::store_app_identity_sha256(entry),
            reason: reason.clone(),
        },
    }
}

fn resolve_resettable_store_apps(
    entries: &[wcleaner_windows::StoreAppEntry],
    package_full_names: &[String],
) -> anyhow::Result<Vec<wcleaner_windows::StoreAppEntry>> {
    let selected = resolve_exact_store_apps(entries, package_full_names)?;
    for entry in &selected {
        wcleaner_windows::validate_store_app_removable(entry)
            .map_err(|error| target_invalid(format!("{}: {error}", entry.package_full_name)))?;
    }
    Ok(selected)
}

fn dedupe_store_app_entries_by_identity(
    entries: Vec<wcleaner_windows::StoreAppEntry>,
) -> anyhow::Result<Vec<wcleaner_windows::StoreAppEntry>> {
    let mut by_package =
        std::collections::BTreeMap::<String, wcleaner_windows::StoreAppEntry>::new();
    for entry in entries {
        let key = entry.package_full_name.to_ascii_lowercase();
        if let Some(existing) = by_package.get(&key) {
            if wcleaner_windows::store_app_identity_sha256(existing)
                != wcleaner_windows::store_app_identity_sha256(&entry)
            {
                return Err(target_invalid(format!(
                    "package identity evidence differs across accounts for {}",
                    entry.package_full_name
                )));
            }
        } else {
            by_package.insert(key, entry);
        }
    }
    Ok(by_package.into_values().collect())
}

fn scoped_store_app_entries_for_removal(
    inventory: &wcleaner_windows::StoreAppInventory,
    all_users: bool,
) -> anyhow::Result<Vec<wcleaner_windows::StoreAppEntry>> {
    if !all_users {
        return wcleaner_windows::current_user_store_app_entries(inventory)
            .map_err(blocked_by_state);
    }
    let mut entries = Vec::new();
    let mut incomplete = Vec::new();
    for account in &inventory.accounts {
        if account.query.state == wcleaner_windows::StoreAppQueryState::Ok {
            entries.extend(account.registrations.iter().cloned());
        } else {
            incomplete.push(serde_json::json!({
                "user_security_id": account.user_security_id,
                "state": account.query.state,
                "detail": account.query.detail,
            }));
        }
    }
    if !incomplete.is_empty() {
        return Err(blocked_by_state(format!(
            "all-user package registration inventory is incomplete; scope-aware removal requires complete identity evidence: {}",
            serde_json::to_string(&incomplete).unwrap_or_default()
        )));
    }
    if inventory.accounts.is_empty() {
        return Err(blocked_by_state(
            "all-user package registration inventory contains no accounts",
        ));
    }
    dedupe_store_app_entries_by_identity(entries)
}

fn store_app_registration_evidence(
    inventory: &wcleaner_windows::StoreAppInventory,
    entry: &wcleaner_windows::StoreAppEntry,
) -> serde_json::Value {
    let mut registered_user_sids = Vec::new();
    let mut current_user_registration = false;
    for account in &inventory.accounts {
        if account.query.state != wcleaner_windows::StoreAppQueryState::Ok {
            continue;
        }
        if account.registrations.iter().any(|package| {
            package
                .package_full_name
                .eq_ignore_ascii_case(&entry.package_full_name)
        }) {
            registered_user_sids.push(account.user_security_id.clone());
            current_user_registration |= account.current_user;
        }
    }
    registered_user_sids.sort();
    registered_user_sids.dedup();
    serde_json::json!({
        "registered_user_sids": registered_user_sids,
        "registered_account_count": registered_user_sids.len(),
        "current_user_registration": current_user_registration,
        "other_user_registration_count": registered_user_sids.len().saturating_sub(usize::from(current_user_registration)),
    })
}

fn store_app_provisioning_evidence(
    inventory: &wcleaner_windows::StoreAppInventory,
    entry: &wcleaner_windows::StoreAppEntry,
) -> serde_json::Value {
    let query_ok = inventory.provisioned.query.state == wcleaner_windows::StoreAppQueryState::Ok;
    let exact_package_provisioned = query_ok.then(|| {
        inventory.provisioned.packages.iter().any(|package| {
            package
                .package_full_name
                .eq_ignore_ascii_case(&entry.package_full_name)
        })
    });
    let package_family_provisioned_full_names = query_ok.then(|| {
        let mut names = inventory
            .provisioned
            .packages
            .iter()
            .filter(|package| {
                package
                    .package_family_name
                    .eq_ignore_ascii_case(&entry.package_family_name)
            })
            .map(|package| package.package_full_name.clone())
            .collect::<Vec<_>>();
        names.sort();
        names.dedup();
        names
    });
    let package_family_provisioned = package_family_provisioned_full_names
        .as_ref()
        .map(|names| !names.is_empty());
    serde_json::json!({
        "query_state": inventory.provisioned.query.state,
        "query_detail": inventory.provisioned.query.detail,
        "exact_package_provisioned": exact_package_provisioned,
        "package_family_provisioned": package_family_provisioned,
        "package_family_provisioned_full_names": package_family_provisioned_full_names,
        "deprovision_requested": false,
        "wcleaner_never_deprovisions": true,
    })
}

fn load_store_app_inventory_and_operation_simulator(
    inventory_fixture: Option<&PathBuf>,
    query: &wcleaner_windows::StoreAppInventoryQuery,
) -> anyhow::Result<(
    wcleaner_windows::StoreAppInventory,
    Option<wcleaner_windows::StoreAppOperationSimulator>,
)> {
    if let Some(path) = inventory_fixture {
        let simulator =
            wcleaner_windows::StoreAppOperationSimulator::load(path).map_err(target_invalid)?;
        let inventory = simulator.inventory_snapshot().clone();
        return Ok((inventory, Some(simulator)));
    }
    let inventory = wcleaner_windows::discover_store_app_inventory(query)
        .map_err(|error| anyhow::anyhow!(error))?;
    Ok((inventory, None))
}

struct SimulatedStoreAppExecutor {
    simulator: wcleaner_windows::StoreAppOperationSimulator,
    operation_id: String,
    removal_scope: wcleaner_windows::StoreAppRemovalScope,
    approved_batch_package_full_names: Vec<String>,
}

impl wcleaner_engine::ItemExecutor for SimulatedStoreAppExecutor {
    fn execute(
        &mut self,
        target: &wcleaner_core::CleanupTarget,
    ) -> Result<serde_json::Value, String> {
        let (operation, result) =
            match target {
                wcleaner_core::CleanupTarget::StoreAppPackage {
                    package_full_name,
                    expected_identity_sha256,
                } => (
                    wcleaner_core::PrivilegedOperation::RemoveStoreAppPackage {
                        operation_id: self.operation_id.clone(),
                        package_full_name: package_full_name.clone(),
                        expected_identity_sha256: expected_identity_sha256.clone(),
                        all_users: self.removal_scope.is_all_users(),
                    },
                    wcleaner_windows::remove_store_app_package_with_backend(
                        &mut self.simulator,
                        package_full_name,
                        expected_identity_sha256,
                        self.removal_scope,
                        &self.approved_batch_package_full_names,
                    ),
                ),
                wcleaner_core::CleanupTarget::StoreAppPackageReset {
                    package_full_name,
                    expected_identity_sha256,
                } => (
                    wcleaner_core::PrivilegedOperation::ResetStoreAppPackage {
                        operation_id: self.operation_id.clone(),
                        package_full_name: package_full_name.clone(),
                        expected_identity_sha256: expected_identity_sha256.clone(),
                    },
                    wcleaner_windows::reset_store_app_package_with_backend(
                        &mut self.simulator,
                        package_full_name,
                        expected_identity_sha256,
                    ),
                ),
                _ => return Err(
                    "simulated store app executor supports only store app reset/removal targets"
                        .into(),
                ),
            };
        let result = match result {
            Ok(result) => result,
            Err(error) => {
                if let Some(store_app_error) =
                    wcleaner_windows::parse_store_app_operation_error(&error)
                {
                    return Err(serde_json::json!({
                        "kind": "store_app_worker_failure",
                        "message": format!(
                            "elevated worker failed approved item: {}",
                            store_app_error
                                .get("message")
                                .and_then(serde_json::Value::as_str)
                                .unwrap_or("store app operation failed")
                        ),
                        "store_app_error": store_app_error,
                        "simulated_fixture_execution": true,
                    })
                    .to_string());
                }
                return Err(error);
            }
        };
        let mut result = result;
        if let Some(object) = result.as_object_mut() {
            object.insert(
                "simulated_fixture_execution".into(),
                serde_json::json!(true),
            );
        }
        Ok(serde_json::json!({
            "status": "completed",
            "operation": operation,
            "result": result,
            "simulated_fixture_execution": true,
        }))
    }
}

enum StoreAppOperationExecutor {
    SkipsOnly,
    Elevated(wcleaner_engine::ElevatedItemExecutor),
    Simulated(SimulatedStoreAppExecutor),
}

impl wcleaner_engine::ItemExecutor for StoreAppOperationExecutor {
    fn execute(
        &mut self,
        target: &wcleaner_core::CleanupTarget,
    ) -> Result<serde_json::Value, String> {
        match self {
            Self::Elevated(executor) => executor.execute(target),
            Self::Simulated(executor) => executor.execute(target),
            Self::SkipsOnly => Err("no executable packages in this batch".into()),
        }
    }
}

fn connect_store_app_operation_executor(
    simulator: Option<wcleaner_windows::StoreAppOperationSimulator>,
    plan: &wcleaner_core::OperationPlan,
    approval: &wcleaner_core::Approval,
    now: u64,
    removal_scope: wcleaner_windows::StoreAppRemovalScope,
) -> anyhow::Result<StoreAppOperationExecutor> {
    if plan.targets.iter().all(|target| {
        matches!(
            target,
            wcleaner_core::CleanupTarget::StoreAppPackageSkipped { .. }
        )
    }) {
        return Ok(StoreAppOperationExecutor::SkipsOnly);
    }
    if let Some(simulator) = simulator {
        return Ok(StoreAppOperationExecutor::Simulated(
            SimulatedStoreAppExecutor {
                simulator,
                operation_id: plan.id.clone(),
                removal_scope,
                approved_batch_package_full_names: plan
                    .targets
                    .iter()
                    .filter_map(|target| match target {
                        wcleaner_core::CleanupTarget::StoreAppPackage {
                            package_full_name, ..
                        } => Some(package_full_name.clone()),
                        _ => None,
                    })
                    .collect(),
            },
        ));
    }
    connect_elevated_executor(plan, approval, now).map(StoreAppOperationExecutor::Elevated)
}

fn operation_output_items(
    store: &wcleaner_storage::Store,
    operation_id: &str,
) -> anyhow::Result<Vec<serde_json::Value>> {
    Ok(store
        .all_operation_items(operation_id)?
        .into_iter()
        .map(|item| {
            serde_json::json!({
                "item_key": item.item_key,
                "state": item.state,
                "target": serde_json::from_str::<serde_json::Value>(&item.target_json)
                    .unwrap_or_else(|_| serde_json::json!(item.target_json)),
                "payload": serde_json::from_str::<serde_json::Value>(&item.payload_json)
                    .unwrap_or_else(|_| serde_json::json!(item.payload_json)),
                "updated_epoch_seconds": item.updated_epoch_seconds,
            })
        })
        .collect())
}

fn leftover_scan_journal_evidence(leftover_scan: &serde_json::Value) -> Option<serde_json::Value> {
    let candidates = leftover_scan.get("candidates")?.as_array()?;
    let issues = leftover_scan
        .get("issues")
        .and_then(serde_json::Value::as_array)
        .cloned()
        .unwrap_or_default();
    Some(serde_json::json!({
        "requested": leftover_scan.get("requested").cloned().unwrap_or(serde_json::Value::Null),
        "read_only": leftover_scan.get("read_only").cloned().unwrap_or(serde_json::Value::Null),
        "candidate_count": candidates.len(),
        "issue_count": issues.len(),
        "truncated": leftover_scan.get("truncated").cloned().unwrap_or(serde_json::Value::Null),
        "cancelled": leftover_scan.get("cancelled").cloned().unwrap_or(serde_json::Value::Null),
        "candidates": candidates.iter().take(100).cloned().collect::<Vec<_>>(),
        "issues": issues.iter().take(100).cloned().collect::<Vec<_>>(),
        "bounded": true,
        "bounded_entries_per_collection": 100,
    }))
}

fn journal_store_app_leftover_scan(
    database: &std::path::Path,
    operation_id: &str,
    leftover_scan: &serde_json::Value,
) -> anyhow::Result<serde_json::Value> {
    let Some(evidence) = leftover_scan_journal_evidence(leftover_scan) else {
        return Ok(serde_json::json!({
            "attempted": false,
            "journaled": false,
            "reason": "read-only leftover scan did not run",
        }));
    };
    let mut store = wcleaner_storage::Store::open(database)?;
    let now = std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)?
        .as_secs();
    store.record_operation_evidence(operation_id, "store_app_leftover_scan", &evidence, now)?;
    Ok(serde_json::json!({
        "attempted": true,
        "journaled": true,
        "transition": "evidence:store_app_leftover_scan",
        "bounded": true,
    }))
}

fn execute_store_app_plan(
    plan: &wcleaner_core::OperationPlan,
    approval: &wcleaner_core::Approval,
    database: &std::path::Path,
    executor: &mut StoreAppOperationExecutor,
    now: u64,
) -> anyhow::Result<(wcleaner_engine::ExecutionReport, Vec<serde_json::Value>)> {
    let mut store = wcleaner_storage::Store::open(database)?;
    let cancellation = cli_cancellation_token()?;
    let report = wcleaner_engine::execute_plan(
        &mut store,
        plan,
        approval,
        executor,
        &mut || cancellation.load(std::sync::atomic::Ordering::Relaxed),
        now,
    )?;
    let items = operation_output_items(&store, &plan.id)?;
    Ok((report, items))
}

fn cleanup_target_identity(target: &wcleaner_core::CleanupTarget) -> String {
    match target {
        wcleaner_core::CleanupTarget::File { path } => {
            format!("file:{}", wcleaner_core::normalize_path(path))
        }
        wcleaner_core::CleanupTarget::JunkFile { path, .. } => {
            format!("file:{}", wcleaner_core::normalize_path(path))
        }
        wcleaner_core::CleanupTarget::Directory { path } => {
            format!("directory:{}", wcleaner_core::normalize_path(path))
        }
        wcleaner_core::CleanupTarget::RegistryKey { path, view } => format!(
            "registry-key:{}:{}",
            format!("{view:?}").to_ascii_lowercase(),
            wcleaner_core::normalize_path(path)
        ),
        wcleaner_core::CleanupTarget::RegistryValue {
            key_path,
            value_name,
            view,
        } => format!(
            "registry-value:{}:{}::{}",
            format!("{view:?}").to_ascii_lowercase(),
            wcleaner_core::normalize_path(key_path),
            value_name.to_ascii_lowercase()
        ),
        other => format!(
            "target:{}",
            wcleaner_core::stable_hex_digest(
                serde_json::to_string(other).unwrap_or_default().as_bytes()
            )
        ),
    }
}

fn sort_and_dedup_cleanup_targets(targets: &mut Vec<wcleaner_core::CleanupTarget>) {
    let mut keyed = targets
        .drain(..)
        .map(|target| (cleanup_target_identity(&target), target))
        .collect::<Vec<_>>();
    keyed.sort_by(|left, right| left.0.cmp(&right.0));
    keyed.dedup_by(|left, right| left.0 == right.0);
    *targets = keyed.into_iter().map(|(_, target)| target).collect();
}

fn select_automatic_cleanup_targets(
    targets: &[wcleaner_core::CleanupTarget],
    selections: &[String],
) -> anyhow::Result<Vec<wcleaner_core::CleanupTarget>> {
    if selections.is_empty() {
        return Ok(targets.to_vec());
    }
    let mut by_identity = std::collections::HashMap::<String, Vec<usize>>::new();
    for (index, target) in targets.iter().enumerate() {
        by_identity
            .entry(cleanup_target_identity(target))
            .or_default()
            .push(index);
    }
    let mut selected = Vec::new();
    let mut seen = std::collections::BTreeSet::new();
    for selection in selections {
        let normalized = selection.trim().to_ascii_lowercase();
        if normalized.is_empty() {
            return Err(target_invalid("cleanup target selection must not be empty"));
        }
        if !seen.insert(normalized.clone()) {
            continue;
        }
        let empty = Vec::new();
        let matches = by_identity.get(&normalized).unwrap_or(&empty);
        if matches.len() != 1 {
            return Err(target_invalid(format!(
                "cleanup target selection must match exactly one automatic candidate, found {}: {selection}",
                matches.len()
            )));
        }
        selected.push(targets[matches[0]].clone());
    }
    Ok(selected)
}

fn lock_recovery_purge_coordination(
    database: &std::path::Path,
) -> Result<Option<std::fs::File>, anyhow::Error> {
    if !database.is_file() {
        return Ok(None);
    }
    wcleaner_storage::lock_cleanup_database(database)
        .map(Some)
        .map_err(|error| {
            blocked_by_state(format!(
                "backup purge could not coordinate with active cleanup or recovery: {error}"
            ))
        })
}

fn active_recovery_backup_ids(
    database: &std::path::Path,
) -> Result<std::collections::BTreeSet<String>, anyhow::Error> {
    if !database.exists() {
        return Err(blocked_by_state(format!(
            "active recovery database is missing ({}) and cannot prove which backups are safe to purge",
            database.display()
        )));
    }
    let store = wcleaner_storage::ReadOnlyStore::open_existing(database)
        .map_err(|error| anyhow::anyhow!("active operation database unavailable: {error}"))?;
    Ok(
        wcleaner_backup::manager::active_recovery_backup_ids(&store)?
            .into_iter()
            .collect(),
    )
}

fn infer_junk_account_scope(roots: &[PathBuf]) -> wcleaner_core::AccountScope {
    let machine_roots = [r"C:\Windows", r"C:\ProgramData"];
    if roots.iter().any(|root| {
        let normalized = root.display().to_string().replace('/', "\\").to_lowercase();
        machine_roots.iter().any(|machine| {
            let machine = machine.to_lowercase();
            normalized == machine || normalized.starts_with(&format!("{machine}\\"))
        })
    }) {
        wcleaner_core::AccountScope::Machine
    } else {
        wcleaner_core::AccountScope::CurrentUser
    }
}

fn default_history_database() -> PathBuf {
    if let Some(base) = std::env::var_os("LOCALAPPDATA") {
        PathBuf::from(base).join("WCleaner").join("history.db")
    } else {
        PathBuf::from("wcleaner-history.db")
    }
}

fn default_trace_library_root() -> PathBuf {
    if let Some(base) = std::env::var_os("LOCALAPPDATA") {
        PathBuf::from(base).join("WCleaner").join("TraceLibrary")
    } else {
        PathBuf::from("wcleaner-trace-library")
    }
}

fn capture_scope_mapping(
    scope_root: &std::path::Path,
) -> Option<(wcleaner_tracing::TracePathScope, String, String)> {
    use wcleaner_tracing::TracePathScope;
    let canonical = scope_root
        .canonicalize()
        .unwrap_or_else(|_| scope_root.to_path_buf())
        .display()
        .to_string()
        .trim_end_matches('\\')
        .to_lowercase();
    let candidates: Vec<(Option<std::ffi::OsString>, TracePathScope, &str)> = vec![
        (
            std::env::var_os("ProgramFiles"),
            TracePathScope::ProgramFiles,
            "<PROGRAMFILES>",
        ),
        (
            std::env::var_os("ProgramFiles(x86)"),
            TracePathScope::ProgramFilesX86,
            "<PROGRAMFILESX86>",
        ),
        (
            std::env::var_os("ProgramData"),
            TracePathScope::ProgramData,
            "<PROGRAMDATA>",
        ),
        (
            std::env::var_os("LOCALAPPDATA"),
            TracePathScope::UserLocalAppData,
            "<LOCALAPPDATA>",
        ),
        (
            std::env::var_os("APPDATA"),
            TracePathScope::UserAppData,
            "<APPDATA>",
        ),
        (
            std::env::var_os("USERPROFILE"),
            TracePathScope::UserProfile,
            "<USERPROFILE>",
        ),
    ];
    let mut best: Option<(TracePathScope, String, String, usize)> = None;
    for (env, scope, placeholder) in candidates {
        let Some(env) = env else { continue };
        let root_path = std::path::PathBuf::from(env);
        let root = root_path
            .canonicalize()
            .map(|path| path.display().to_string())
            .unwrap_or_else(|_| root_path.display().to_string())
            .trim_end_matches('\\')
            .to_lowercase();
        if canonical == root || canonical.starts_with(&format!("{root}\\")) {
            let prefix = canonical[root.len()..].trim_start_matches('\\').to_string();
            if best.as_ref().is_none_or(|(_, _, _, len)| root.len() > *len) {
                best = Some((scope, placeholder.to_string(), prefix, root.len()));
            }
        }
    }
    best.map(|(scope, placeholder, prefix, _)| (scope, placeholder, prefix))
}

fn capture_path_scope_mappings() -> Vec<wcleaner_tracing::PathScopeMapping> {
    use wcleaner_tracing::TracePathScope;
    let candidates: Vec<(Option<std::ffi::OsString>, TracePathScope, &str)> = vec![
        (
            std::env::var_os("SystemRoot").map(|root| {
                let mut path = std::path::PathBuf::from(root);
                path.push("System32");
                path.into_os_string()
            }),
            TracePathScope::System,
            "<SYSTEM32>",
        ),
        (
            std::env::var_os("SystemRoot"),
            TracePathScope::Windows,
            "<WINDOWS>",
        ),
        (
            std::env::var_os("ProgramFiles"),
            TracePathScope::ProgramFiles,
            "<PROGRAMFILES>",
        ),
        (
            std::env::var_os("ProgramFiles(x86)"),
            TracePathScope::ProgramFilesX86,
            "<PROGRAMFILESX86>",
        ),
        (
            std::env::var_os("ProgramData"),
            TracePathScope::ProgramData,
            "<PROGRAMDATA>",
        ),
        (
            std::env::var_os("LOCALAPPDATA"),
            TracePathScope::UserLocalAppData,
            "<LOCALAPPDATA>",
        ),
        (
            std::env::var_os("APPDATA"),
            TracePathScope::UserAppData,
            "<APPDATA>",
        ),
        (
            std::env::var_os("USERPROFILE"),
            TracePathScope::UserProfile,
            "<USERPROFILE>",
        ),
    ];
    candidates
        .into_iter()
        .filter_map(|(root, scope, placeholder)| {
            root.map(|root| wcleaner_tracing::PathScopeMapping {
                placeholder: placeholder.to_string(),
                root: std::path::PathBuf::from(root).display().to_string(),
                scope,
            })
        })
        .collect()
}

fn capture_completeness_to_trace(
    completeness: &wcleaner_capture::CaptureCompleteness,
) -> wcleaner_tracing::CaptureCompleteness {
    use wcleaner_capture::CaptureCompletenessState;
    match completeness.state {
        CaptureCompletenessState::Complete if completeness.events_lost == 0 => {
            wcleaner_tracing::CaptureCompleteness::Complete
        }
        CaptureCompletenessState::Complete => wcleaner_tracing::CaptureCompleteness::DroppedEvents,
        CaptureCompletenessState::Cancelled => wcleaner_tracing::CaptureCompleteness::Cancelled,
        _ => wcleaner_tracing::CaptureCompleteness::Truncated,
    }
}

fn portable_registry_hive_form(identity: &str) -> String {
    let lower = identity.to_lowercase();
    if lower.starts_with("hkusers\\") {
        format!("HKEY_USERS{}", &identity[7..])
    } else if lower == "hkusers" {
        "HKEY_USERS".to_string()
    } else if lower.starts_with("hklm\\") {
        format!("HKEY_LOCAL_MACHINE{}", &identity[4..])
    } else {
        identity.to_string()
    }
}

fn normalize_capture_path_text(path: &str) -> String {
    let replaced: String = path
        .chars()
        .map(|character| if character == '/' { '\\' } else { character })
        .collect();
    let prefix_len = if replaced.starts_with("\\\\") {
        2
    } else if replaced.starts_with(char::from(92)) {
        1
    } else {
        0
    };
    let mut normalized = String::with_capacity(replaced.len());
    normalized.push_str(&replaced[..prefix_len]);
    let mut first = true;
    for component in replaced[prefix_len..]
        .split(char::from(92))
        .filter(|component| !component.is_empty())
    {
        if !first {
            normalized.push('\\');
        }
        first = false;
        normalized.push_str(component);
    }
    normalized
}

fn capture_file_path_is_portable_prepared(path: &str, normalized_roots: &[String]) -> bool {
    let normalized = normalize_capture_path_text(path);
    if normalized
        .split(char::from(92))
        .any(|component| component == "." || component == "..")
    {
        return false;
    }
    normalized_roots.iter().any(|root| {
        normalized.eq_ignore_ascii_case(root)
            || (normalized.len() > root.len()
                && normalized
                    .get(..root.len())
                    .is_some_and(|head| head.eq_ignore_ascii_case(root))
                && normalized.as_bytes().get(root.len()) == Some(&b'\\'))
    })
}

#[cfg(test)]
fn capture_file_path_is_portable(
    path: &str,
    mappings: &[wcleaner_tracing::PathScopeMapping],
) -> bool {
    let normalized_roots = mappings
        .iter()
        .map(|mapping| {
            normalize_capture_path_text(&mapping.root)
                .trim_end_matches(char::from(92))
                .to_string()
        })
        .collect::<Vec<_>>();
    capture_file_path_is_portable_prepared(path, &normalized_roots)
}

fn capture_registry_identity_is_portable(identity: &str, current_user_sid: Option<&str>) -> bool {
    let trimmed = identity.trim();
    let mut normalized = String::with_capacity(trimmed.len());
    for character in trimmed.chars() {
        if character == '/' {
            normalized.push('\\');
        } else {
            normalized.push(character.to_ascii_lowercase());
        }
    }
    if normalized == "hklm" || normalized.starts_with("hklm\\") {
        return true;
    }
    let Some(rest) = normalized.strip_prefix("hkusers\\") else {
        return false;
    };
    let first = rest.split(char::from(92)).next().unwrap_or_default();
    if first.is_empty() {
        return false;
    }
    if current_user_sid.is_some_and(|sid| first.eq_ignore_ascii_case(sid)) {
        return true;
    }
    !is_sid_shaped_component(first)
}

fn is_sid_shaped_component(component: &str) -> bool {
    component.strip_prefix("s-1-").is_some_and(|remainder| {
        !remainder.is_empty()
            && remainder
                .chars()
                .all(|character| character.is_ascii_digit() || character == '-')
    })
}

fn convert_captured_records(
    records: &[wcleaner_capture::CapturedChangeRecord],
    scope_root: Option<&std::path::Path>,
    installer_pid: u32,
    broad_capture: bool,
    path_scopes: &[wcleaner_tracing::PathScopeMapping],
) -> (Vec<wcleaner_tracing::TraceRecord>, Vec<String>, usize) {
    use wcleaner_capture::{CaptureOperation, CapturedTarget};
    use wcleaner_core::{Confidence, RegistryView};
    use wcleaner_tracing::{TraceBeforeState, TraceOperation, TraceRecord, TraceTarget};
    let mut out: Vec<TraceRecord> = Vec::new();
    let mut notes = Vec::new();
    let mut skipped_unscoped = 0usize;
    let mapping = scope_root.and_then(capture_scope_mapping);
    let current_user_sid = broad_capture
        .then(wcleaner_windows::current_user_sid)
        .flatten();
    let normalized_portable_roots = path_scopes
        .iter()
        .map(|mapping| {
            normalize_capture_path_text(&mapping.root)
                .trim_end_matches(char::from(92))
                .to_string()
        })
        .collect::<Vec<_>>();
    // Repeated create/write cycles of the same target collapse into one
    // record, keeping the strongest evidence.
    let mut seen: std::collections::BTreeMap<String, usize> = std::collections::BTreeMap::new();
    for record in records {
        let identity: String;
        let target: TraceTarget;
        match &record.target {
            CapturedTarget::File {
                scoped_relative_path,
                normalized_path,
                ..
            } => {
                if broad_capture {
                    if !capture_file_path_is_portable_prepared(
                        normalized_path,
                        &normalized_portable_roots,
                    ) {
                        skipped_unscoped += 1;
                        continue;
                    }
                } else if scoped_relative_path.is_none() || mapping.is_none() {
                    skipped_unscoped += 1;
                    continue;
                }
                // Kernel capture identities may lose drive-letter mapping
                // (volume device paths that never resolved). Without a drive
                // prefix the path is ambiguous evidence — excluded rather
                // than resolved against the wrong volume.
                let bytes = normalized_path.as_bytes();
                let has_drive = bytes.len() > 2
                    && bytes[0].is_ascii_alphabetic()
                    && bytes[1] == b':'
                    && bytes[2] == 92;
                if !has_drive {
                    skipped_unscoped += 1;
                    continue;
                }
                // TraceTarget::File takes the full machine path; normalization
                // maps it onto portable scopes itself.
                identity = format!("file:{}", normalized_path.to_lowercase());
                // Kernel file mutation events do not carry a reliable final
                // directory bit. For create records, post-capture live state is
                // the least-lossy evidence available at the same point where
                // file hashes are collected; absent or already-replaced paths
                // remain file-shaped rather than guessed as directories.
                let is_dir = matches!(&record.operation, CaptureOperation::Create)
                    && std::fs::metadata(normalized_path)
                        .map(|metadata| metadata.is_dir())
                        .unwrap_or(false);
                target = TraceTarget::File {
                    path: normalized_path.clone(),
                    is_dir,
                };
            }
            CapturedTarget::RegistryKey {
                normalized_key_path,
                scoped_relative_path,
                ..
            } => {
                if broad_capture {
                    if !capture_registry_identity_is_portable(
                        normalized_key_path,
                        current_user_sid.as_deref(),
                    ) {
                        skipped_unscoped += 1;
                        continue;
                    }
                } else if scoped_relative_path.is_none() {
                    // Outside the configured registry scope (or no registry
                    // scope configured): system-wide capture noise is never
                    // imported into a trace log.
                    skipped_unscoped += 1;
                    continue;
                }
                identity = format!("rk:{}", normalized_key_path.to_lowercase());
                target = TraceTarget::RegistryKey {
                    key_path: portable_registry_hive_form(normalized_key_path),
                    view: RegistryView::X64,
                };
            }
            CapturedTarget::RegistryValue {
                normalized_key_path,
                value_name,
                scoped_relative_path,
                ..
            } => {
                if broad_capture {
                    if !capture_registry_identity_is_portable(
                        normalized_key_path,
                        current_user_sid.as_deref(),
                    ) {
                        skipped_unscoped += 1;
                        continue;
                    }
                } else if scoped_relative_path.is_none() {
                    skipped_unscoped += 1;
                    continue;
                }
                identity = format!(
                    "rv:{}:{}",
                    normalized_key_path.to_lowercase(),
                    value_name.to_lowercase()
                );
                target = TraceTarget::RegistryValue {
                    key_path: portable_registry_hive_form(normalized_key_path),
                    value_name: value_name.clone(),
                    view: RegistryView::X64,
                };
            }
        }
        let (operation, op_identity) = match &record.operation {
            CaptureOperation::Create => (TraceOperation::Create, "create"),
            CaptureOperation::Modify => (TraceOperation::Modify, "modify"),
            CaptureOperation::Delete => (TraceOperation::Delete, "delete"),
            CaptureOperation::Rename => {
                // For uninstallation the meaningful artifact is the final
                // rename destination; treat it as a created artifact. The
                // source evidence stays in record metadata.
                (TraceOperation::Create, "create")
            }
        };
        let identity = format!("{op_identity}:{identity}");
        if let Some(existing) = seen.get(&identity).copied() {
            if record.metadata.contains_key("post_capture_file_sha256")
                && let Some(slot) = out.get_mut(existing)
            {
                for (key, value) in &record.metadata {
                    slot.metadata.insert(key.clone(), value.clone());
                }
            }
            continue;
        }
        let mut metadata = record.metadata.clone();
        if let Some(pid) = record.attribution.process_id {
            metadata.insert("attribution_process_id".to_string(), pid.to_string());
        }
        if let Some(instance) = &record.attribution.process_instance {
            if let Some(sequence) = instance.sequence_number {
                metadata.insert(
                    "attribution_process_sequence".to_string(),
                    sequence.to_string(),
                );
            }
            if let Some(image) = instance
                .image_identity
                .as_ref()
                .or(instance.image_path.as_ref())
            {
                metadata.insert("attribution_image_path".to_string(), image.clone());
            }
            metadata.insert(
                "attribution_process_start_time".to_string(),
                instance.started_system_time.clone(),
            );
        }
        if let Some(source) = &record.source_normalized_path {
            metadata.insert("rename_source".to_string(), source.clone());
        }
        metadata.insert("provider_task".to_string(), record.provider_task.clone());
        let attributed_to_installer = record.attribution.process_id == Some(installer_pid);
        let included_only_by_process_option = record
            .metadata
            .contains_key(wcleaner_capture::CAPTURE_PROCESS_INCLUDE_METADATA_KEY);
        let before_state = match operation {
            TraceOperation::Create => Some(TraceBeforeState::Absent),
            _ => None,
        };
        let index = out.len();
        seen.insert(identity, index);
        out.push(TraceRecord {
            sequence: 0,
            operation,
            target,
            before_state,
            ownership_confidence: if included_only_by_process_option {
                Confidence::Low
            } else if attributed_to_installer {
                Confidence::High
            } else {
                Confidence::Medium
            },
            shared_resource: false,
            complete: true,
            metadata,
        });
    }
    for (index, record) in out.iter_mut().enumerate() {
        record.sequence = (index + 1) as u64;
    }
    if skipped_unscoped > 0 {
        if broad_capture {
            notes.push(format!(
                "{skipped_unscoped} captured record(s) were outside supported portable file scopes or machine-independent registry roots and excluded"
            ));
        } else {
            notes.push(format!(
                "{skipped_unscoped} captured record(s) were outside the scope root and excluded"
            ));
        }
    }
    (out, notes, skipped_unscoped)
}

fn traced_target_still_present(target: &wcleaner_core::CleanupTarget) -> bool {
    match target {
        wcleaner_core::CleanupTarget::File { path }
        | wcleaner_core::CleanupTarget::Directory { path } => std::path::Path::new(path).exists(),
        wcleaner_core::CleanupTarget::RegistryKey { path, view } => {
            // Conservative: a verification error means presence is unknown, so
            // the target is reported as a residue rather than assumed gone.
            wcleaner_windows::registry_key_exists(view, path).unwrap_or(true)
        }
        wcleaner_core::CleanupTarget::RegistryValue {
            key_path,
            value_name,
            view,
        } => wcleaner_windows::registry_value_exists(view, key_path, value_name).unwrap_or(true),
        _ => false,
    }
}

fn resolve_backup_vault(vault: Option<PathBuf>) -> anyhow::Result<PathBuf> {
    let vault = vault.unwrap_or_else(default_backup_vault);
    wcleaner_backup::validate_backup_vault_path(&vault)
        .map_err(|error| target_invalid(error.to_string()))?;
    Ok(vault)
}

fn default_backup_vault() -> PathBuf {
    if let Some(path) =
        std::env::var_os("WCLEANER_BACKUP_VAULT").filter(|_| !wcleaner_windows::store_channel())
    {
        return PathBuf::from(path);
    }
    wcleaner_windows::default_backup_vault()
}

#[derive(Subcommand)]
enum BrowserCommand {
    Profiles,
    Extensions,
    ExtensionPlan {
        #[arg(
            long = "stable-id",
            required_unless_present = "extension_name",
            conflicts_with = "extension_name"
        )]
        stable_id: Vec<String>,
        /// Exact extension display name. Repeat for a reviewed batch.
        #[arg(long = "extension-name")]
        extension_name: Vec<String>,
        /// Browser filter used with --extension-name: chrome, edge, opera, firefox, or internet-explorer.
        #[arg(long)]
        browser: Option<String>,
        /// Exact profile name or profile id used with --extension-name.
        #[arg(long)]
        profile: Option<String>,
        /// Restrict exact-name resolution to the browser's default profile (compatibility use).
        #[arg(long, hide = true)]
        default_profile: bool,
    },
    ExtensionRemove {
        #[arg(
            long = "stable-id",
            required_unless_present = "extension_name",
            conflicts_with = "extension_name"
        )]
        stable_id: Vec<String>,
        /// Exact extension display name. Repeat for a reviewed batch.
        #[arg(long = "extension-name")]
        extension_name: Vec<String>,
        /// Browser filter used with --extension-name: chrome, edge, opera, firefox, or internet-explorer.
        #[arg(long)]
        browser: Option<String>,
        /// Exact profile name or profile id used with --extension-name.
        #[arg(long)]
        profile: Option<String>,
        /// Restrict exact-name resolution to the browser's default profile (compatibility use).
        #[arg(long, hide = true)]
        default_profile: bool,
        #[arg(long)]
        approve: bool,
        #[arg(long, default_value_os_t = default_history_database())]
        database: PathBuf,
    },
    Clean {
        #[arg(long)]
        browser: String,
        #[arg(long)]
        profile_id: String,
        #[arg(long)]
        category: String,
        #[arg(long)]
        database: PathBuf,
        #[arg(long)]
        approve: bool,
        #[arg(long)]
        approval_fingerprint: String,
    },
    HistoryScan {
        #[arg(long, default_value_t = 6)]
        max_depth: usize,
        #[arg(long, default_value_t = 20_000)]
        max_entries: usize,
    },
}

#[derive(Subcommand)]
enum WipeCommand {
    FreeSpace {
        #[arg(long)]
        drive: String,
        #[arg(long, default_value_t = 1, value_parser = clap::value_parser!(u32).range(1..=3))]
        passes: u32,
        #[arg(long)]
        confirm_irreversible: bool,
        #[arg(long)]
        max_fill_mb: Option<u64>,
        #[arg(long, default_value_t = 1024)]
        min_free_mb: u64,
        #[arg(long)]
        allow_removable: bool,
        /// Review the selected volume and planned safeguards without creating history or starting mutation.
        #[arg(long)]
        scan_only: bool,
        /// Stream newline-delimited JSON progress events instead of only the final JSON document.
        #[arg(long)]
        progress: bool,
        #[arg(long, default_value_os_t = default_history_database())]
        database: PathBuf,
    },
}

#[derive(Subcommand)]
enum JunkCommand {
    Scan {
        #[arg(long)]
        root: Vec<PathBuf>,
        #[arg(long = "pattern")]
        patterns: Vec<String>,
        #[arg(long = "exclude")]
        exclusions: Vec<String>,
        #[arg(long, default_value_t = 8)]
        max_depth: usize,
        #[arg(long, default_value_t = 50_000)]
        max_entries: usize,
        #[arg(long)]
        min_age_days: Option<u64>,
        /// Named disposable-location presets: temp, dumps, error-reports,
        /// thumbnails, windows-update, browser-cache. Repeatable; combined with --root.
        #[arg(long)]
        preset: Vec<String>,
        #[arg(long, value_enum, default_value_t = JunkScanSort::Size)]
        sort: JunkScanSort,
        #[arg(long = "cleanup-target")]
        selected_cleanup_targets: Vec<String>,
    },
    Clean {
        #[arg(long)]
        root: Vec<PathBuf>,
        #[arg(long = "pattern")]
        patterns: Vec<String>,
        #[arg(long = "exclude")]
        exclusions: Vec<String>,
        #[arg(long, default_value_t = 8)]
        max_depth: usize,
        #[arg(long, default_value_t = 50_000)]
        max_entries: usize,
        #[arg(long)]
        min_age_days: Option<u64>,
        /// Named disposable-location presets: temp, dumps, error-reports,
        /// thumbnails, windows-update, browser-cache. Repeatable; combined with --root.
        #[arg(long)]
        preset: Vec<String>,
        #[arg(long, default_value_os_t = default_history_database())]
        database: PathBuf,
        #[arg(long)]
        approve: bool,
        #[arg(long)]
        approve_automatic_cleanup: bool,
        #[arg(long)]
        approval_fingerprint: String,
        #[arg(long = "cleanup-target")]
        selected_cleanup_targets: Vec<String>,
    },
}

#[derive(Clone, ValueEnum)]
enum JunkScanSort {
    Size,
    Path,
}

#[derive(Subcommand)]
enum TraceCommand {
    Snapshot {
        #[arg(long)]
        root: PathBuf,
        #[arg(long)]
        output: PathBuf,
        #[arg(long, default_value_t = 100_000)]
        max_entries: usize,
    },
    Diff {
        #[arg(long)]
        before: PathBuf,
        #[arg(long)]
        after: PathBuf,
    },
    RegistrySnapshot {
        #[arg(long)]
        key: String,
        #[arg(long, value_enum, default_value_t = RegistryViewChoice::X64)]
        view: RegistryViewChoice,
        #[arg(long)]
        output: PathBuf,
    },
    RegistryDiff {
        #[arg(long)]
        before: PathBuf,
        #[arg(long)]
        after: PathBuf,
    },
    /// Request a running monitored capture in this artifact root to pause at the kernel boundary.
    PauseCapture {
        #[arg(long)]
        artifact_root: PathBuf,
    },
    /// Request a paused monitored capture in this artifact root to resume into a new ETL segment.
    ResumeCapture {
        #[arg(long)]
        artifact_root: PathBuf,
    },
    /// Request a running or paused monitored capture in this artifact root to cancel.
    /// Cancellation stops kernel capture honestly; it never produces a successful trace archive.
    CancelCapture {
        #[arg(long)]
        artifact_root: PathBuf,
    },
    /// Reconcile a capture whose owner died before finalization. Stops only the
    /// journaled WCleaner ETW session if still running and marks artifacts cancelled/discard.
    ReconcileCapture {
        #[arg(long)]
        artifact_root: PathBuf,
    },
    /// Convenience monitored-installer capture: broad process-tree capture,
    /// portable scope filtering, and a generated collision-resistant log id.
    MonitorInstaller {
        /// Override the generated log id. Must use the trace-library log-id
        /// character rules and not already exist.
        #[arg(long)]
        log_id: Option<String>,
        /// Override the display name. Defaults to the installer file name.
        #[arg(long)]
        display_name: Option<String>,
        /// Use an explicit artifact root so pause/resume/cancel capture controls can target this run.
        #[arg(long)]
        artifact_root: Option<PathBuf>,
        #[arg(long)]
        product_id: Option<String>,
        /// File roots excluded from converted records (exact or descendant).
        #[arg(long)]
        exclude_file_root: Vec<PathBuf>,
        /// Registry roots excluded from converted records.
        #[arg(long)]
        exclude_registry_root: Vec<String>,
        /// Process image file names excluded from converted records.
        #[arg(long)]
        exclude_process_name: Vec<String>,
        /// Exact process image paths excluded from converted records. Exclusions win over inclusions.
        #[arg(long)]
        exclude_process_path: Vec<PathBuf>,
        /// Exact process image paths additionally included in converted records when observed during capture.
        #[arg(long)]
        include_process_path: Vec<PathBuf>,
        /// Force the authenticated elevated-worker capture path (test/support use).
        #[arg(long, hide = true)]
        use_elevated_worker: bool,
        #[arg(
            long,
            num_args = 1..,
            required = true,
            trailing_var_arg = true,
            allow_hyphen_values = true
        )]
        installer: Vec<String>,
    },
    CaptureRun {
        #[arg(long)]
        log_id: String,
        #[arg(long)]
        display_name: String,
        /// Use an explicit artifact root so pause/resume/cancel capture controls can target this run.
        #[arg(long)]
        artifact_root: Option<PathBuf>,
        /// Keep capture active this many seconds after installer exit for a first application launch (maximum 3600).
        #[arg(long, default_value_t = 0)]
        post_install_capture_seconds: u64,
        #[arg(long)]
        scope_root: Option<PathBuf>,
        #[arg(long)]
        registry_scope: Vec<String>,
        /// Capture all file/registry locations written by the installer process
        /// tree, then keep only records with portable machine-independent scope
        /// identity. Requires --scope-to-installer so this cannot become an
        /// unfiltered system-wide log by accident.
        #[arg(long)]
        broad_capture: bool,
        #[arg(long)]
        product_id: Option<String>,
        /// File roots excluded from converted records (exact or descendant).
        /// Conversion-time noise filtering only: the raw capture artifacts can
        /// still contain these events.
        #[arg(long)]
        exclude_file_root: Vec<PathBuf>,
        /// Registry roots excluded from converted records.
        #[arg(long)]
        exclude_registry_root: Vec<String>,
        /// Process image file names excluded from converted records.
        #[arg(long)]
        exclude_process_name: Vec<String>,
        /// Exact process image paths excluded from converted records. Exclusions win over inclusions.
        #[arg(long)]
        exclude_process_path: Vec<PathBuf>,
        /// Exact process image paths additionally included in converted records when observed during capture.
        #[arg(long)]
        include_process_path: Vec<PathBuf>,
        /// Restrict converted records to this process id (the installer),
        /// fail-closed when its start was not observed or the pid was reused.
        #[arg(long)]
        scope_process_pid: Option<u32>,
        /// Include unambiguous descendant processes of --scope-process-pid.
        #[arg(long)]
        scope_include_descendants: bool,

        /// Scope converted records to the installer process this command
        /// launches (pid known only after launch, unlike --scope-process-pid
        /// which targets an already-running process). Fail-closed if the
        /// installer start was not captured.
        #[arg(long)]
        scope_to_installer: bool,
        /// Force the authenticated elevated-worker capture path (test/support use).
        #[arg(long, hide = true)]
        use_elevated_worker: bool,
        #[arg(
            long,
            num_args = 1..,
            required = true,
            trailing_var_arg = true,
            allow_hyphen_values = true
        )]
        installer: Vec<String>,
    },
    Rename {
        #[arg(long)]
        log_id: String,
        #[arg(long)]
        display_name: String,
    },
    SetIcon {
        #[arg(long)]
        log_id: String,
        /// Path to a .png or .ico image file. Validated before storage.
        #[arg(long)]
        path: String,
    },
    ClearIcon {
        #[arg(long)]
        log_id: String,
    },
    Delete {
        #[arg(long)]
        log_id: String,
        #[arg(long)]
        confirm: bool,
    },
    Export {
        #[arg(long)]
        log_id: String,
        #[arg(long)]
        output: PathBuf,
        #[arg(long)]
        zip: bool,
        /// Export a human-readable HTML report instead of the portable archive.
        #[arg(long)]
        html: bool,
        /// Export a human-readable plain-text report instead of the portable archive.
        #[arg(long)]
        text: bool,
    },
    Import {
        #[arg(long)]
        archive: PathBuf,
    },
    Logs {
        /// Case-insensitive substring search over log id, display name, product id, and version.
        #[arg(long)]
        query: Option<String>,
        #[arg(long, value_parser = ["txt", "html", "xls"])]
        export: Option<String>,
        /// New file for the exported list. Existing files are never replaced.
        #[arg(long)]
        output: Option<PathBuf>,
    },
    PlanUninstall {
        #[arg(
            long,
            required_unless_present = "log_name",
            conflicts_with = "log_name"
        )]
        log_id: Option<String>,
        /// Exact trace-log display name. Ambiguity or absence fails closed.
        #[arg(long)]
        log_name: Option<String>,
        #[arg(long, default_value_os_t = default_trace_library_root())]
        library: PathBuf,
        #[arg(long, default_value = "complete", value_parser = ["complete", "advanced", "custom"])]
        mode: String,
        /// Exact trace record sequence to include in a custom-mode plan. Repeat or comma-separate.
        #[arg(long, value_delimiter = ',')]
        select: Vec<u64>,
    },
    ExecuteUninstall {
        #[arg(
            long,
            required_unless_present = "log_name",
            conflicts_with = "log_name"
        )]
        log_id: Option<String>,
        /// Exact trace-log display name. Ambiguity or absence fails closed.
        #[arg(long)]
        log_name: Option<String>,
        #[arg(long, default_value_os_t = default_history_database())]
        database: PathBuf,
        #[arg(long)]
        approve: bool,
        #[arg(long, default_value_os_t = default_trace_library_root())]
        library: PathBuf,
        #[arg(long, default_value = "complete", value_parser = ["complete", "advanced", "custom"])]
        mode: String,
        #[arg(long, value_delimiter = ',')]
        select: Vec<u64>,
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
        #[arg(long = "exclude")]
        exclusions: Vec<String>,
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
        #[arg(long = "exclude")]
        exclusions: Vec<String>,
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
enum PrivacyHistoryCommand {
    Scan {
        #[arg(long)]
        category: Option<String>,
        #[arg(long, default_value_t = 6)]
        max_depth: usize,
        #[arg(long, default_value_t = 20_000)]
        max_entries: usize,
        #[arg(long = "cleanup-target")]
        selected_cleanup_targets: Vec<String>,
        #[arg(long, hide = true)]
        registry_fixture_root: Option<String>,
    },
    Clean {
        #[arg(long)]
        category: String,
        #[arg(long)]
        database: PathBuf,
        #[arg(long)]
        approve: bool,
        #[arg(long)]
        approval_fingerprint: String,
        #[arg(long = "cleanup-target")]
        selected_cleanup_targets: Vec<String>,
        #[arg(long, hide = true)]
        registry_fixture_root: Option<String>,
    },
}

#[derive(Subcommand)]
enum HistoryCommand {
    List {
        #[arg(long, default_value_os_t = default_history_database())]
        database: PathBuf,
        #[arg(long, default_value_t = 100)]
        limit: usize,
        #[arg(long)]
        include_targets: bool,
        #[arg(long)]
        vault: Option<PathBuf>,
    },
    Details {
        #[arg(long, default_value_os_t = default_history_database())]
        database: PathBuf,
        #[arg(long)]
        operation_id: String,
        #[arg(long)]
        include_targets: bool,
        #[arg(long)]
        vault: Option<PathBuf>,
    },
    PurgeOlderThan {
        #[arg(long, default_value_os_t = default_history_database())]
        database: PathBuf,
        #[arg(long)]
        days: u64,
        #[arg(long)]
        confirm: bool,
    },
    Export {
        #[arg(long)]
        database: PathBuf,
        #[arg(long, value_enum, default_value_t = ExportFormat::Json)]
        format: ExportFormat,
        #[arg(long)]
        output: PathBuf,
        #[arg(long)]
        vault: Option<PathBuf>,
        #[arg(long, default_value_t = 100)]
        limit: usize,
        #[arg(long)]
        include_targets: bool,
    },
}

#[derive(Subcommand)]
enum RecoverCommand {
    Plan {
        #[arg(long, default_value_os_t = default_history_database())]
        database: PathBuf,
        #[arg(long)]
        operation_id: String,
    },
    Reconcile {
        #[arg(long, default_value_os_t = default_history_database())]
        database: PathBuf,
    },
    Resume {
        #[arg(long, default_value_os_t = default_history_database())]
        database: PathBuf,
        #[arg(long)]
        operation_id: String,
        #[arg(long)]
        approve: bool,
        #[arg(long, default_value_t = 300)]
        approval_seconds: u64,
    },
}

#[derive(Subcommand)]
enum UninstallCommand {
    Execute {
        #[arg(long)]
        stable_id: String,
        #[arg(long)]
        database: PathBuf,
        #[arg(long)]
        approve: bool,
        #[arg(long)]
        approve_automatic_cleanup: bool,
        #[arg(
            long,
            help = "Continue without verified new restore-point protection after reviewing the risk"
        )]
        allow_restore_point_unavailable: bool,
        #[arg(
            long,
            help = "Run an uninstaller that has no digital signature, after deciding to trust it"
        )]
        allow_unsigned_uninstaller: bool,
        #[arg(long, value_enum, default_value_t = ScanLevel::Moderate)]
        intensity: ScanLevel,
        #[arg(long, default_value_t = 8)]
        max_depth: usize,
        #[arg(long, default_value_t = 10_000)]
        max_entries: usize,
        #[arg(long = "exclude")]
        exclusions: Vec<String>,
        #[arg(long)]
        all_user_profiles: bool,
        #[arg(long = "search-location")]
        search_locations: Vec<PathBuf>,
        #[arg(long = "cleanup-target")]
        selected_cleanup_targets: Vec<String>,
        #[arg(long)]
        traced_log: Option<String>,
        #[arg(long, default_value = "complete")]
        traced_mode: String,
    },
    ExecuteVendor {
        #[arg(long, required = true)]
        stable_id: Vec<String>,
        #[arg(long)]
        database: PathBuf,
        #[arg(long)]
        approve: bool,
        #[arg(long)]
        forced_msi: bool,
        #[arg(long)]
        prefer_quiet: bool,
        #[arg(long)]
        interactive_fallback: bool,
        #[arg(
            long,
            help = "Continue without verified new restore-point protection after reviewing the risk"
        )]
        allow_restore_point_unavailable: bool,
        #[arg(
            long,
            help = "Run an uninstaller that has no digital signature, after deciding to trust it"
        )]
        allow_unsigned_uninstaller: bool,
    },
    ResumeVendorBatch {
        #[arg(long)]
        operation_id: String,
        #[arg(long)]
        database: PathBuf,
        #[arg(long)]
        approve: bool,
        #[arg(
            long,
            help = "Also retry failed items; cancellation outcomes (1602/1223) are never retried"
        )]
        retry_failed: bool,
        #[arg(
            long,
            help = "Continue without verified new restore-point protection after reviewing the risk"
        )]
        allow_restore_point_unavailable: bool,
    },
    /// Request a pause of any running vendor batch at the next item boundary.
    /// The in-flight uninstaller always finishes; not-yet-started items stay
    /// pending for resume-vendor-batch.
    PauseBatch,
    /// Clear a batch pause request so resumed batches run to completion.
    ClearBatchPause,
    PlanVendorBatch {
        #[arg(long, required = true)]
        stable_id: Vec<String>,
        #[arg(long)]
        forced_msi: bool,
        #[arg(long)]
        prefer_quiet: bool,
        #[arg(long, hide = true, value_name = "PATH")]
        inventory_fixture: Option<PathBuf>,
    },
    Plan {
        #[arg(long)]
        stable_id: String,
        #[arg(long, value_enum, default_value_t = ScanLevel::Moderate)]
        intensity: ScanLevel,
        #[arg(long, default_value_t = 8)]
        max_depth: usize,
        #[arg(long, default_value_t = 10_000)]
        max_entries: usize,
        #[arg(long = "exclude")]
        exclusions: Vec<String>,
        #[arg(long)]
        all_user_profiles: bool,
        #[arg(long = "search-location")]
        search_locations: Vec<PathBuf>,
        /// Local trace library included as advisory local-log evidence.
        #[arg(long, default_value_os_t = default_trace_library_root())]
        trace_library: PathBuf,
        #[arg(long, hide = true, value_name = "PATH")]
        inventory_fixture: Option<PathBuf>,
    },
    ForcedScan {
        #[arg(long)]
        exact_name: Option<String>,
        #[arg(long, value_enum)]
        bitness: Option<RegistryViewChoice>,
        #[arg(long)]
        path: Option<PathBuf>,
        #[arg(long, value_enum, default_value_t = ScanLevel::Moderate)]
        intensity: ScanLevel,
        #[arg(long, default_value_t = 8)]
        max_depth: usize,
        #[arg(long, default_value_t = 10_000)]
        max_entries: usize,
        #[arg(long = "exclude")]
        exclusions: Vec<String>,
        /// Additional first-level directory searched only for exact forced-removal name matches.
        #[arg(long = "search-location")]
        search_locations: Vec<PathBuf>,
        #[arg(long = "cleanup-target")]
        selected_cleanup_targets: Vec<String>,
        /// Search the local trace log library for installation logs related to this forced-removal target.
        #[arg(long)]
        trace_log_query: Option<String>,
        #[arg(long, default_value_os_t = default_trace_library_root())]
        trace_library: PathBuf,
        #[arg(long, hide = true, value_name = "PATH")]
        inventory_fixture: Option<PathBuf>,
    },
    ForcedClean {
        #[arg(long)]
        exact_name: Option<String>,
        #[arg(long, value_enum)]
        bitness: Option<RegistryViewChoice>,
        #[arg(long)]
        path: Option<PathBuf>,
        #[arg(long, value_enum, default_value_t = ScanLevel::Moderate)]
        intensity: ScanLevel,
        #[arg(long, default_value_t = 8)]
        max_depth: usize,
        #[arg(long, default_value_t = 10_000)]
        max_entries: usize,
        #[arg(long = "exclude")]
        exclusions: Vec<String>,
        /// Must repeat every search location used by the reviewed forced scan so rescans cannot drift.
        #[arg(long = "search-location")]
        search_locations: Vec<PathBuf>,
        #[arg(long, default_value_os_t = default_history_database())]
        database: PathBuf,
        #[arg(long)]
        approve: bool,
        #[arg(long)]
        approve_automatic_cleanup: bool,
        #[arg(long)]
        approval_fingerprint: String,
        #[arg(long = "cleanup-target")]
        selected_cleanup_targets: Vec<String>,
        #[arg(long, hide = true, value_name = "PATH")]
        inventory_fixture: Option<PathBuf>,
    },
}

#[derive(Subcommand)]
enum HunterCommand {
    Windows,
    /// Resolve a .lnk shortcut to its target and match it against inventory
    /// install locations. Identity never comes from the shortcut name.
    ResolveShortcut {
        #[arg(long)]
        path: String,
        #[arg(long, hide = true, value_name = "PATH")]
        inventory_fixture: Option<PathBuf>,
    },
    /// Resolve a dropped file — executable, document, directory or shortcut —
    /// to an installed product. .lnk files resolve through their target;
    /// everything else matches by path against inventory install locations.
    ResolveFile {
        #[arg(long)]
        path: String,
        #[arg(long, hide = true, value_name = "PATH")]
        inventory_fixture: Option<PathBuf>,
    },
    ProcessDetails {
        #[arg(long)]
        pid: u32,
    },
    Close {
        #[arg(long)]
        pid: u32,
        #[arg(long)]
        approve: bool,
        #[arg(long, default_value_os_t = default_history_database())]
        database: PathBuf,
    },
    Uninstall {
        #[arg(long)]
        pid: u32,
        #[arg(long)]
        stable_id: Option<String>,
        #[arg(long)]
        approve: bool,
        #[arg(long)]
        forced_msi: bool,
        #[arg(
            long,
            help = "Continue without verified new restore-point protection after reviewing the risk"
        )]
        allow_restore_point_unavailable: bool,
        #[arg(
            long,
            help = "Run an uninstaller that has no digital signature, after deciding to trust it"
        )]
        allow_unsigned_uninstaller: bool,
        #[arg(long, default_value_os_t = default_history_database())]
        database: PathBuf,
    },
}

fn positive_usize(value: &str) -> Result<usize, String> {
    let parsed = value
        .parse::<usize>()
        .map_err(|error| format!("expected a positive integer: {error}"))?;
    if parsed == 0 {
        Err("value must be at least 1".into())
    } else {
        Ok(parsed)
    }
}

#[derive(Subcommand)]
enum InventoryCommand {
    ProfileLocations,
    Details {
        #[arg(long)]
        stable_id: String,
    },
    RemoveListEntry {
        #[arg(long)]
        stable_id: String,
        #[arg(long)]
        approve: bool,
        #[arg(long, default_value_os_t = default_history_database())]
        database: PathBuf,
    },
    Rename {
        #[arg(long)]
        stable_id: String,
        #[arg(long)]
        new_name: String,
        #[arg(long)]
        approve: bool,
        #[arg(long, default_value_os_t = default_history_database())]
        database: PathBuf,
    },
    Change {
        #[arg(long)]
        stable_id: String,
        #[arg(long)]
        launch: bool,
    },
    Repair {
        #[arg(long)]
        stable_id: String,
        #[arg(long)]
        launch: bool,
    },
    /// Read-only Windows Installer maintenance inspection: product contexts,
    /// cached-installer evidence, and supported change/repair/removal paths.
    Maintenance {
        #[arg(long)]
        stable_id: String,
        #[arg(long, hide = true, value_name = "PATH")]
        inventory_fixture: Option<PathBuf>,
    },
    List {
        #[arg(long)]
        include_hidden: bool,
        #[arg(long = "match")]
        match_patterns: Vec<String>,
        /// Revo-compatible name-only wildcard match. `/m` is translated to
        /// this option for `inventory list` compatibility.
        #[arg(long = "match-name")]
        match_name_patterns: Vec<String>,
        /// Include install locations in legacy tab-separated list output.
        #[arg(long)]
        install_location: bool,
        /// Include uninstall commands in legacy tab-separated list output.
        #[arg(long)]
        uninstall_command: bool,
        /// Pause after each page in legacy tab-separated output. `/p` is
        /// translated to this option for manual compatibility.
        #[arg(long)]
        interactive_page: bool,
        /// Rows per interactive page. Only used with --interactive-page.
        #[arg(long, default_value_t = 20, value_parser = positive_usize)]
        page_size: usize,
        #[arg(long, default_value_t = 0)]
        offset: usize,
        #[arg(long)]
        limit: Option<usize>,
        /// Machine-readable output format; omit for legacy tab-separated rows.
        #[arg(long, value_enum)]
        format: Option<InventoryOutputFormat>,
        #[arg(long, hide = true, value_name = "PATH")]
        inventory_fixture: Option<PathBuf>,
    },
    Export {
        #[arg(long)]
        include_hidden: bool,
        /// Include full machine-use details: extra registry/command/account
        /// columns in tabular formats, or the complete legacy InstallEntry
        /// JSON array (with a privacy warning) instead of the minimized
        /// shareable JSON projection.
        #[arg(long)]
        include_private_details: bool,
        #[arg(long, value_enum, default_value_t = InventoryOutputFormat::Json)]
        format: InventoryOutputFormat,
        /// New file for the exported list. Existing files are never replaced.
        #[arg(long)]
        output: PathBuf,
        #[arg(long = "match")]
        match_patterns: Vec<String>,
        #[arg(long, default_value_t = 0)]
        offset: usize,
        #[arg(long)]
        limit: Option<usize>,
        #[arg(long, hide = true, value_name = "PATH")]
        inventory_fixture: Option<PathBuf>,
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
enum InventoryOutputFormat {
    Json,
    Txt,
    Html,
    Xls,
    Csv,
}

fn render_inventory(
    entries: &[wcleaner_core::InstallEntry],
    format: &InventoryOutputFormat,
    include_private_details: bool,
) -> anyhow::Result<String> {
    use wcleaner_exporters::InventoryExportFormat as Table;
    let table = match format {
        InventoryOutputFormat::Json => {
            return Ok(if include_private_details {
                wcleaner_exporters::export_inventory_machine_json(entries)
            } else {
                wcleaner_exporters::export_inventory_shareable_json(entries)
            });
        }
        InventoryOutputFormat::Txt => Table::Txt,
        InventoryOutputFormat::Html => Table::Html,
        InventoryOutputFormat::Xls => Table::Xls,
        InventoryOutputFormat::Csv => Table::Csv,
    };
    if include_private_details {
        Ok(wcleaner_exporters::export_inventory_details(entries, table))
    } else {
        Ok(wcleaner_exporters::export_inventory(
            &wcleaner_exporters::inventory_rows(entries),
            table,
        ))
    }
}

fn cleanup_targets_for_path(
    path: &std::path::Path,
) -> Result<Vec<wcleaner_core::CleanupTarget>, anyhow::Error> {
    let metadata = std::fs::symlink_metadata(path)?;
    if metadata.is_file() || metadata.file_type().is_symlink() {
        return Ok(vec![wcleaner_core::CleanupTarget::File {
            path: path.display().to_string(),
        }]);
    }
    if !metadata.is_dir() {
        return Err(target_invalid(format!(
            "cleanup target is neither a file nor directory: {}",
            path.display()
        )));
    }
    let mut targets = Vec::new();
    for child in std::fs::read_dir(path)? {
        let child = child?;
        let child_path = child.path();
        let metadata = std::fs::symlink_metadata(&child_path)?;
        if metadata.is_dir() && !metadata.file_type().is_symlink() {
            targets.push(wcleaner_core::CleanupTarget::Directory {
                path: child_path.display().to_string(),
            });
        } else {
            targets.push(wcleaner_core::CleanupTarget::File {
                path: child_path.display().to_string(),
            });
        }
    }
    Ok(targets)
}

fn file_scan_roots_with_custom_locations(
    entry: &wcleaner_core::InstallEntry,
    all_user_profiles: bool,
    custom_locations: &[PathBuf],
) -> (
    Vec<wcleaner_scanner::FileScanRoot>,
    Option<wcleaner_windows::ProfileSearchLocationReport>,
    Vec<PathBuf>,
    Vec<String>,
) {
    let (base_locations, report) = if all_user_profiles {
        let report = wcleaner_windows::all_user_profile_search_locations();
        (report.locations.clone(), Some(report))
    } else {
        (wcleaner_windows::default_profile_search_locations(), None)
    };
    let mut seen = std::collections::HashSet::new();
    let mut locations = Vec::new();
    for location in base_locations
        .into_iter()
        .chain(custom_locations.iter().cloned())
    {
        if seen.insert(wcleaner_core::normalize_path(&location.to_string_lossy())) {
            locations.push(location);
        }
    }
    let derivation = wcleaner_windows::file_scan_roots_for_install_in_locations(entry, &locations);
    (
        derivation.roots,
        report,
        locations,
        derivation.skipped_locations,
    )
}

fn execute_privileged_file_targets(
    module: wcleaner_core::Module,
    targets: Vec<wcleaner_core::CleanupTarget>,
    database: &std::path::Path,
    operation_prefix: &str,
    account_scope: wcleaner_core::AccountScope,
) -> Result<wcleaner_engine::ExecutionReport, anyhow::Error> {
    let user_sid = wcleaner_windows::current_user_sid()
        .ok_or_else(|| anyhow::anyhow!("current user SID unavailable"))?;
    let now = std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)?
        .as_secs();
    let plan = wcleaner_core::OperationPlan {
        id: format!(
            "{operation_prefix}-{}",
            wcleaner_core::stable_hex_digest(
                format!(
                    "{module:?}|{now}|{user_sid}|{}",
                    serde_json::to_string(&targets)?
                )
                .as_bytes()
            )
        ),
        module,
        account_scope: account_scope.clone(),
        scan_intensity: Some(wcleaner_core::ScanIntensity::Safe),
        targets,
        requested_by_sid: user_sid.clone(),
        created_epoch_seconds: now,
    };
    let approval = wcleaner_core::Approval {
        operation_id: plan.id.clone(),
        plan_fingerprint: plan.fingerprint(),
        account_scope,
        granted_by_sid: user_sid,
        expires_epoch_seconds: wcleaner_core::approval_expiration_epoch_seconds(
            now,
            plan.targets.len(),
        ),
    };
    let mut executor = connect_elevated_executor(&plan, &approval, now)?;
    let mut store = wcleaner_storage::Store::open(database)?;
    let cancellation = cli_cancellation_token()?;
    Ok(wcleaner_engine::execute_plan(
        &mut store,
        &plan,
        &approval,
        &mut executor,
        &mut || cancellation.load(std::sync::atomic::Ordering::Relaxed),
        now,
    )?)
}

fn completed_operation_details(
    database: &std::path::Path,
    operation_id: &str,
    detail_key: &str,
) -> Result<Vec<serde_json::Value>, anyhow::Error> {
    let store = wcleaner_storage::ReadOnlyStore::open_existing(database)
        .map_err(|error| anyhow::anyhow!("operation history unavailable: {error}"))?;
    let Some(record) = store
        .operation_history_record(operation_id)
        .map_err(|error| anyhow::anyhow!("operation history record unavailable: {error}"))?
    else {
        return Ok(Vec::new());
    };
    let mut details = Vec::new();
    for item in record.items {
        if item.state != "completed" {
            continue;
        }
        let payload: serde_json::Value = serde_json::from_str(&item.payload_json)?;
        if let Some(detail) = payload
            .get("result")
            .and_then(|result| result.get(detail_key))
        {
            details.push(detail.clone());
        }
    }
    Ok(details)
}

fn traced_operation_item_outcomes(
    database: &std::path::Path,
    operation_id: &str,
) -> Result<Vec<serde_json::Value>, anyhow::Error> {
    let store = wcleaner_storage::ReadOnlyStore::open_existing(database)
        .map_err(|error| anyhow::anyhow!("operation history unavailable: {error}"))?;
    let Some(record) = store
        .operation_history_record(operation_id)
        .map_err(|error| anyhow::anyhow!("operation history record unavailable: {error}"))?
    else {
        return Ok(Vec::new());
    };
    Ok(record
        .items
        .iter()
        .map(|item| {
            let target = serde_json::from_str::<serde_json::Value>(&item.target_json)
                .unwrap_or(serde_json::Value::Null);
            let payload = serde_json::from_str::<serde_json::Value>(&item.payload_json)
                .unwrap_or(serde_json::Value::Null);
            serde_json::json!({
                "item_key": item.item_key,
                "state": item.state,
                "target": target,
                "backup_id": json_first_value(&payload, "backup_id")
                    .or_else(|| json_first_value(&payload, "registry_backup_id"))
                    .and_then(serde_json::Value::as_str),
                "error": payload.get("error").cloned().unwrap_or(serde_json::Value::Null),
            })
        })
        .collect())
}

#[cfg(test)]
fn completed_operation_detail(
    database: &std::path::Path,
    operation_id: &str,
    detail_key: &str,
) -> Result<Option<serde_json::Value>, anyhow::Error> {
    Ok(
        completed_operation_details(database, operation_id, detail_key)?
            .into_iter()
            .next(),
    )
}

fn firefox_extension_removal_details(
    database: &std::path::Path,
    operation_id: &str,
) -> Result<Vec<serde_json::Value>, anyhow::Error> {
    let mut details =
        completed_operation_details(database, operation_id, "firefox_extension_removal")?;
    details.extend(completed_operation_details(
        database,
        operation_id,
        "firefox_extension_batch_removal",
    )?);
    Ok(details)
}

fn parse_browser_kind_filter(value: &str) -> anyhow::Result<wcleaner_browser::BrowserKind> {
    match value.to_ascii_lowercase().as_str() {
        "chrome" => Ok(wcleaner_browser::BrowserKind::Chrome),
        "edge" => Ok(wcleaner_browser::BrowserKind::Edge),
        "opera" => Ok(wcleaner_browser::BrowserKind::Opera),
        "firefox" => Ok(wcleaner_browser::BrowserKind::Firefox),
        "ie" | "internet-explorer" | "internet_explorer" => {
            Ok(wcleaner_browser::BrowserKind::InternetExplorer)
        }
        _ => Err(target_invalid(format!(
            "unsupported browser filter '{value}'; expected chrome, edge, opera, firefox, or internet-explorer"
        ))),
    }
}

fn default_browser_profile_id(
    roots: &[wcleaner_browser::BrowserProfileRoot],
    browser: &wcleaner_browser::BrowserKind,
) -> anyhow::Result<Option<String>> {
    if matches!(browser, wcleaner_browser::BrowserKind::InternetExplorer) {
        return Ok(None);
    }
    let candidates = roots
        .iter()
        .filter(|root| root.browser == *browser)
        .filter(|root| match browser {
            wcleaner_browser::BrowserKind::Chrome | wcleaner_browser::BrowserKind::Edge => {
                root.profile_id == "Default"
            }
            wcleaner_browser::BrowserKind::Opera => true,
            wcleaner_browser::BrowserKind::Firefox => {
                let id = root.profile_id.to_ascii_lowercase();
                id == "default" || id.ends_with(".default") || id.ends_with(".default-release")
            }
            wcleaner_browser::BrowserKind::InternetExplorer => false,
        })
        .collect::<Vec<_>>();
    if candidates.len() > 1 {
        return Err(target_invalid(format!(
            "default {} profile is ambiguous across {} profile roots",
            format!("{browser:?}").to_ascii_lowercase(),
            candidates.len()
        )));
    }
    Ok(candidates.first().map(|root| root.profile_id.clone()))
}

fn resolve_browser_extension_selections(
    report: &wcleaner_browser::BrowserInventoryReport,
    roots: &[wcleaner_browser::BrowserProfileRoot],
    stable_ids: &[String],
    extension_names: &[String],
    browser_filter: Option<&str>,
    profile_filter: Option<&str>,
    default_profile: bool,
) -> anyhow::Result<Vec<wcleaner_browser::BrowserExtension>> {
    if stable_ids.is_empty() && extension_names.is_empty() {
        return Err(target_invalid(
            "at least one stable extension ID or exact extension name is required",
        ));
    }
    if !stable_ids.is_empty() && !extension_names.is_empty() {
        return Err(target_invalid(
            "use either stable extension IDs or exact extension names, not both",
        ));
    }
    if !stable_ids.is_empty()
        && (browser_filter.is_some() || profile_filter.is_some() || default_profile)
    {
        return Err(target_invalid(
            "browser/profile name-resolution filters cannot be combined with stable extension IDs",
        ));
    }
    let browser = browser_filter.map(parse_browser_kind_filter).transpose()?;
    let default_profile_id = if default_profile {
        browser
            .as_ref()
            .map(|browser| default_browser_profile_id(roots, browser))
            .transpose()?
            .flatten()
    } else {
        None
    };
    let profile_matches = |extension: &wcleaner_browser::BrowserExtension| {
        if let Some(profile) = profile_filter {
            extension.profile_id.eq_ignore_ascii_case(profile)
                || extension
                    .profile_name
                    .as_deref()
                    .is_some_and(|name| name.eq_ignore_ascii_case(profile))
        } else if let Some(default_id) = default_profile_id.as_deref() {
            extension.profile_id == default_id
        } else {
            !default_profile
                || matches!(
                    browser,
                    Some(wcleaner_browser::BrowserKind::InternetExplorer)
                )
        }
    };
    let browser_matches = |extension: &wcleaner_browser::BrowserExtension| {
        browser
            .as_ref()
            .is_none_or(|browser| extension.browser == *browser)
    };
    let mut selected = Vec::new();
    if !stable_ids.is_empty() {
        let mut seen = std::collections::BTreeSet::new();
        for stable_id in stable_ids {
            if !seen.insert(stable_id.clone()) {
                return Err(target_invalid(format!(
                    "duplicate stable extension ID in removal batch: {stable_id}"
                )));
            }
            let matches = report
                .extensions
                .iter()
                .filter(|extension| extension.stable_id == *stable_id)
                .collect::<Vec<_>>();
            if matches.len() != 1 {
                return Err(target_invalid(format!(
                    "stable extension ID must resolve to exactly one extension, found {}: {stable_id}",
                    matches.len()
                )));
            }
            selected.push((*matches[0]).clone());
        }
        return Ok(selected);
    }
    let mut seen_names = std::collections::BTreeSet::new();
    for name in extension_names {
        let normalized = name.to_ascii_lowercase();
        if !seen_names.insert(normalized) {
            return Err(target_invalid(format!(
                "duplicate exact extension name in removal batch: {name}"
            )));
        }
        let matches = report
            .extensions
            .iter()
            .filter(|extension| {
                extension
                    .name
                    .as_deref()
                    .is_some_and(|extension_name| extension_name.eq_ignore_ascii_case(name))
                    && browser_matches(extension)
                    && profile_matches(extension)
            })
            .collect::<Vec<_>>();
        if matches.len() != 1 {
            return Err(target_invalid(format!(
                "exact extension name must resolve to exactly one extension in the selected browser/profile scope, found {}: {name}",
                matches.len()
            )));
        }
        selected.push((*matches[0]).clone());
    }
    Ok(selected)
}

fn browser_extension_plan_value(
    extension: &wcleaner_browser::BrowserExtension,
    roots: &[wcleaner_browser::BrowserProfileRoot],
) -> serde_json::Value {
    let removal_assessment = wcleaner_browser::assess_browser_extension_removal(extension);
    let (running, process_state_error) =
        match wcleaner_windows::try_browser_processes_running(&extension.browser) {
            Ok(running) => (running, None),
            Err(error) => (Vec::new(), Some(error)),
        };
    let browser_running = if process_state_error.is_some() {
        None
    } else {
        Some(!running.is_empty())
    };
    let mut blockers = Vec::new();
    if process_state_error.is_some() {
        blockers.push("browser-process-state-unavailable");
    }
    if extension.managed_or_policy {
        blockers.push("managed-or-policy-controlled");
    }
    if !running.is_empty() {
        blockers.push("browser-running");
    }
    if matches!(
        removal_assessment.support,
        wcleaner_browser::BrowserExtensionRemovalSupport::Unsupported
    ) {
        blockers.push("unsupported-browser");
    }
    if extension.path.is_none() {
        blockers.push("extension-path-unavailable");
    }
    let preferences_file = match extension.browser {
        wcleaner_browser::BrowserKind::Chrome
        | wcleaner_browser::BrowserKind::Edge
        | wcleaner_browser::BrowserKind::Opera => roots
            .iter()
            .find(|root| {
                root.browser == extension.browser && root.profile_id == extension.profile_id
            })
            .map(|root| {
                let secure = root.root.join("Secure Preferences");
                if secure.is_file() {
                    secure
                } else {
                    root.root.join("Preferences")
                }
            }),
        wcleaner_browser::BrowserKind::Firefox => roots
            .iter()
            .find(|root| {
                root.browser == extension.browser && root.profile_id == extension.profile_id
            })
            .map(|root| root.root.join("extensions.json")),
        wcleaner_browser::BrowserKind::InternetExplorer => None,
    };
    serde_json::json!({
        "extension": extension,
        "removal_assessment": removal_assessment,
        "browser_running": browser_running,
        "browser_process_state_error": process_state_error,
        "running_process_ids": running.iter().map(|process| process.process_id).collect::<Vec<_>>(),
        "blockers": blockers,
        "proposed_scope": {
            "preference_file": preferences_file,
            "preference_record_id": extension.extension_id,
            "extension_path": extension.path,
            "profile_id": extension.profile_id,
            "other_profiles_out_of_scope": true,
            "other_extensions_out_of_scope": true,
        },
    })
}

fn firefox_extension_cleanup_target(
    extension: &wcleaner_browser::BrowserExtension,
    roots: &[wcleaner_browser::BrowserProfileRoot],
) -> anyhow::Result<wcleaner_core::CleanupTarget> {
    if extension.browser != wcleaner_browser::BrowserKind::Firefox {
        return Err(target_invalid(
            "only Firefox extension removal is currently supported; Chromium Secure Preferences is tamper-signed, package-backed Edge uninstall is not implemented, and IE removal is unvalidated",
        ));
    }
    if extension.managed_or_policy {
        return Err(target_invalid(
            "extension is managed or policy-controlled; removal is refused",
        ));
    }
    let root = roots
        .iter()
        .find(|root| {
            root.browser == wcleaner_browser::BrowserKind::Firefox
                && root.profile_id == extension.profile_id
        })
        .ok_or_else(|| target_invalid("firefox profile root for the extension is unavailable"))?;
    let extensions_json_path = root.root.join("extensions.json");
    let current_text = std::fs::read_to_string(&extensions_json_path).map_err(|error| {
        target_invalid(format!(
            "extensions.json unreadable before approval: {error}"
        ))
    })?;
    wcleaner_browser::plan_firefox_extension_removal(&current_text, &extension.extension_id)
        .map_err(target_invalid)?;
    let expected_hash = wcleaner_core::approval_fingerprint(current_text.as_bytes());
    Ok(wcleaner_core::CleanupTarget::FirefoxExtensionRemoval {
        browser: "firefox".into(),
        profile_id: extension.profile_id.clone(),
        profile_root: root.root.display().to_string(),
        extension_id: extension.extension_id.clone(),
        expected_extensions_json_sha256: expected_hash,
    })
}

fn firefox_extension_cleanup_targets(
    extensions: &[wcleaner_browser::BrowserExtension],
    roots: &[wcleaner_browser::BrowserProfileRoot],
) -> anyhow::Result<Vec<wcleaner_core::CleanupTarget>> {
    let mut groups: std::collections::BTreeMap<
        (wcleaner_browser::BrowserKind, String),
        Vec<&wcleaner_browser::BrowserExtension>,
    > = std::collections::BTreeMap::new();
    for extension in extensions {
        groups
            .entry((extension.browser.clone(), extension.profile_id.clone()))
            .or_default()
            .push(extension);
    }
    let mut targets = Vec::new();
    for ((browser, profile_id), group) in groups {
        if browser != wcleaner_browser::BrowserKind::Firefox {
            return Err(target_invalid(
                "only Firefox extension removal is currently supported; Chromium Secure Preferences is tamper-signed, package-backed Edge uninstall is not implemented, and IE removal is unvalidated",
            ));
        }
        if group.len() == 1 {
            targets.push(firefox_extension_cleanup_target(group[0], roots)?);
            continue;
        }
        let root = roots
            .iter()
            .find(|root| root.browser == browser && root.profile_id == profile_id)
            .ok_or_else(|| {
                target_invalid("firefox profile root for the extension batch is unavailable")
            })?;
        let extension_ids = group
            .iter()
            .map(|extension| extension.extension_id.clone())
            .collect::<Vec<_>>();
        let extensions_json_path = root.root.join("extensions.json");
        let current_text = std::fs::read_to_string(&extensions_json_path).map_err(|error| {
            target_invalid(format!(
                "extensions.json unreadable before approval: {error}"
            ))
        })?;
        wcleaner_browser::plan_firefox_extension_batch_removal(&current_text, &extension_ids)
            .map_err(target_invalid)?;
        targets.push(wcleaner_core::CleanupTarget::FirefoxExtensionBatchRemoval {
            browser: "firefox".into(),
            profile_id,
            profile_root: root.root.display().to_string(),
            extension_ids,
            expected_extensions_json_sha256: wcleaner_core::approval_fingerprint(
                current_text.as_bytes(),
            ),
        });
    }
    Ok(targets)
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
enum WindowsPrivacyCategoryLocation {
    Directory {
        variable: &'static str,
        relative: &'static str,
    },
    CommonDialogOpenSave,
    CommonDialogLastVisited,
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
struct WindowsPrivacyCategoryDefinition {
    name: &'static str,
    location: WindowsPrivacyCategoryLocation,
    retention_warning: &'static str,
}

fn windows_privacy_category_definitions() -> Vec<WindowsPrivacyCategoryDefinition> {
    vec![
        WindowsPrivacyCategoryDefinition {
            name: "recent-files",
            location: WindowsPrivacyCategoryLocation::Directory {
                variable: "APPDATA",
                relative: r"Microsoft\Windows\Recent",
            },
            retention_warning: "Clears shortcut history only; original documents are not cleanup targets. Windows may recreate recent-item entries as files are used.",
        },
        WindowsPrivacyCategoryDefinition {
            name: "automatic-jump-lists",
            location: WindowsPrivacyCategoryLocation::Directory {
                variable: "APPDATA",
                relative: r"Microsoft\Windows\Recent\AutomaticDestinations",
            },
            retention_warning: "Clears automatic taskbar jump-list history only; applications and their settings remain installed. Windows may recreate jump lists as applications are used.",
        },
        WindowsPrivacyCategoryDefinition {
            name: "custom-jump-lists",
            location: WindowsPrivacyCategoryLocation::Directory {
                variable: "APPDATA",
                relative: r"Microsoft\Windows\Recent\CustomDestinations",
            },
            retention_warning: "Clears custom taskbar jump-list history only; pinned applications and application settings are not removed. Windows or applications may recreate jump lists.",
        },
        WindowsPrivacyCategoryDefinition {
            name: "common-dialog-open-save",
            location: WindowsPrivacyCategoryLocation::CommonDialogOpenSave,
            retention_warning: "Clears common Open/Save dialog MRU registry entries only; the referenced files and folders are not deleted. Windows recreates entries as dialogs are used.",
        },
        WindowsPrivacyCategoryDefinition {
            name: "common-dialog-last-visited",
            location: WindowsPrivacyCategoryLocation::CommonDialogLastVisited,
            retention_warning: "Clears the last-folder history used by common Open/Save dialogs only; applications, files, and folders are not deleted. Windows recreates entries as dialogs are used.",
        },
        WindowsPrivacyCategoryDefinition {
            name: "windows-error-reports",
            location: WindowsPrivacyCategoryLocation::Directory {
                variable: "LOCALAPPDATA",
                relative: r"Microsoft\Windows\WER",
            },
            retention_warning: "Deletes stored per-user Windows error-report data. This does not diagnose or fix the underlying errors, and Windows may create new reports.",
        },
        WindowsPrivacyCategoryDefinition {
            name: "windows-temp-files",
            location: WindowsPrivacyCategoryLocation::Directory {
                variable: "TEMP",
                relative: "",
            },
            retention_warning: "Deletes reviewed per-user temporary data only. Close applications and installers first: locked items fail rather than being forced, active programs may recreate temporary data, and protected documents or redirected links are skipped.",
        },
        WindowsPrivacyCategoryDefinition {
            name: "crash-dumps",
            location: WindowsPrivacyCategoryLocation::Directory {
                variable: "LOCALAPPDATA",
                relative: "CrashDumps",
            },
            retention_warning: "Deletes stored per-user crash dump files. This does not diagnose or fix the crashes, and future crashes may create new dumps.",
        },
    ]
}

#[derive(Clone, Debug, Eq, PartialEq)]
struct PrivacyRegistryRoots {
    user_root: String,
    machine_root: String,
}

fn validate_privacy_registry_fixture_root(root: &str) -> anyhow::Result<String> {
    let normalized = root.replace('/', "\\").trim_matches('\\').to_string();
    if normalized.len() > 512 || normalized.chars().any(char::is_control) {
        return Err(target_invalid(
            "registry fixture root is too long or contains control characters",
        ));
    }
    let prefix = r"HKCU\Software\WCleaner\Fixtures\";
    if !normalized
        .to_ascii_lowercase()
        .starts_with(&prefix.to_ascii_lowercase())
    {
        return Err(target_invalid(
            "registry fixture root must stay under HKCU\\Software\\WCleaner\\Fixtures",
        ));
    }
    let suffix = &normalized[prefix.len()..];
    if suffix.is_empty()
        || suffix
            .split('\\')
            .any(|component| component.is_empty() || component == "." || component == "..")
    {
        return Err(target_invalid(
            "registry fixture root must name a non-empty fixture leaf without traversal-like components",
        ));
    }
    Ok(normalized)
}

fn privacy_registry_roots(fixture_root: Option<&str>) -> anyhow::Result<PrivacyRegistryRoots> {
    if let Some(root) = fixture_root {
        let root = validate_privacy_registry_fixture_root(root)?;
        return Ok(PrivacyRegistryRoots {
            user_root: format!(r"{root}\HKCU"),
            machine_root: format!(r"{root}\HKLM"),
        });
    }
    Ok(PrivacyRegistryRoots {
        user_root: "HKCU".into(),
        machine_root: "HKLM".into(),
    })
}

fn office_user_registry_base(registry_roots: &PrivacyRegistryRoots) -> String {
    format!(r"{}\Software\Microsoft\Office", registry_roots.user_root)
}

fn office_machine_registry_base(registry_roots: &PrivacyRegistryRoots) -> String {
    format!(r"{}\Software\Microsoft\Office", registry_roots.machine_root)
}

#[derive(Clone, Debug)]
struct PrivacyTargetExclusion {
    identity: String,
    path: String,
    reason: &'static str,
}

#[derive(Clone, Debug, Default)]
struct PrivacyCleanupTargetSelection {
    targets: Vec<wcleaner_core::CleanupTarget>,
    exclusions: Vec<PrivacyTargetExclusion>,
}

fn privacy_metadata_is_reparse_or_link(metadata: &std::fs::Metadata) -> bool {
    if metadata.file_type().is_symlink() {
        return true;
    }
    #[cfg(windows)]
    {
        use std::os::windows::fs::MetadataExt;
        const FILE_ATTRIBUTE_REPARSE_POINT: u32 = 0x400;
        metadata.file_attributes() & FILE_ATTRIBUTE_REPARSE_POINT != 0
    }
    #[cfg(not(windows))]
    {
        false
    }
}

fn privacy_target_exclusion(
    target: &wcleaner_core::CleanupTarget,
    path: &str,
    reason: &'static str,
) -> PrivacyTargetExclusion {
    PrivacyTargetExclusion {
        identity: cleanup_target_identity(target),
        path: path.into(),
        reason,
    }
}

fn privacy_directory_exclusion_reason(
    path: &std::path::Path,
    remaining_review_entries: &mut usize,
) -> Option<&'static str> {
    const MAX_REVIEW_DEPTH: usize = 6;
    const MAX_REVIEW_ENTRIES_PER_DIRECTORY: usize = 1_000;
    for (visited, entry) in walkdir::WalkDir::new(path)
        .follow_links(false)
        .max_depth(MAX_REVIEW_DEPTH)
        .into_iter()
        .enumerate()
    {
        if visited >= MAX_REVIEW_ENTRIES_PER_DIRECTORY {
            return Some("directory exceeds the bounded privacy review entry limit");
        }
        if *remaining_review_entries == 0 {
            return Some("category exceeds the bounded privacy review entry limit");
        }
        *remaining_review_entries -= 1;
        let entry = match entry {
            Ok(entry) => entry,
            Err(_) => return Some("directory could not be fully reviewed"),
        };
        let metadata = match std::fs::symlink_metadata(entry.path()) {
            Ok(metadata) => metadata,
            Err(_) => return Some("directory entry metadata could not be reviewed"),
        };
        if entry.depth() >= MAX_REVIEW_DEPTH && metadata.is_dir() {
            return Some("directory exceeds the bounded privacy review depth");
        }
        if privacy_metadata_is_reparse_or_link(&metadata) {
            return Some("directory contains a redirected link or reparse point");
        }
        if metadata.is_file()
            && entry.path().file_name().is_some_and(|name| {
                wcleaner_core::is_protected_user_document_name(&name.to_string_lossy())
            })
        {
            return Some("directory contains protected user document or media data");
        }
    }
    None
}

fn privacy_cleanup_targets_for_path(
    path: &std::path::Path,
) -> anyhow::Result<PrivacyCleanupTargetSelection> {
    const MAX_TOTAL_DIRECTORY_REVIEW_ENTRIES: usize = 10_000;
    let candidates = cleanup_targets_for_path(path)?;
    let mut remaining_review_entries = MAX_TOTAL_DIRECTORY_REVIEW_ENTRIES;
    let mut selection = PrivacyCleanupTargetSelection::default();
    for target in candidates {
        let target_path = match &target {
            wcleaner_core::CleanupTarget::File { path }
            | wcleaner_core::CleanupTarget::Directory { path } => path.clone(),
            other => unreachable!("privacy file enumeration produced non-file target: {other:?}"),
        };
        let path_buf = PathBuf::from(&target_path);
        let metadata = match std::fs::symlink_metadata(&path_buf) {
            Ok(metadata) => metadata,
            Err(_) => {
                selection.exclusions.push(privacy_target_exclusion(
                    &target,
                    &target_path,
                    "target metadata could not be reviewed",
                ));
                continue;
            }
        };
        let mut exclusion_reason = None;
        if privacy_metadata_is_reparse_or_link(&metadata) {
            exclusion_reason =
                Some("redirected links and reparse points are not privacy cleanup targets");
        } else if let wcleaner_core::PathDisposition::ReviewOnly(reason) =
            wcleaner_core::evaluate_path(&target_path, &[])
        {
            exclusion_reason = Some(match reason {
                wcleaner_core::ProtectionReason::UserDocuments => {
                    "user document, desktop, and download locations are preserved"
                }
                wcleaner_core::ProtectionReason::WindowsRoot => {
                    "Windows system paths are not privacy cleanup targets"
                }
                wcleaner_core::ProtectionReason::RedirectedPath => {
                    "redirected or network paths are not privacy cleanup targets"
                }
                wcleaner_core::ProtectionReason::CustomExclusion
                | wcleaner_core::ProtectionReason::AmbiguousOwnership
                | wcleaner_core::ProtectionReason::SharedDependency => {
                    "path is outside the approved privacy cleanup scope"
                }
            });
        } else if path_buf
            .file_name()
            .is_some_and(|name| name.to_string_lossy().eq_ignore_ascii_case("desktop.ini"))
        {
            exclusion_reason = Some("shell folder metadata is preserved");
        } else if metadata.is_file()
            && path_buf.file_name().is_some_and(|name| {
                wcleaner_core::is_protected_user_document_name(&name.to_string_lossy())
            })
        {
            exclusion_reason = Some("protected user document or media formats are preserved");
        } else if metadata.is_dir() {
            exclusion_reason =
                privacy_directory_exclusion_reason(&path_buf, &mut remaining_review_entries);
        } else if !metadata.is_file() {
            exclusion_reason =
                Some("non-regular filesystem objects are not privacy cleanup targets");
        }
        if let Some(reason) = exclusion_reason {
            selection
                .exclusions
                .push(privacy_target_exclusion(&target, &target_path, reason));
        } else {
            selection.targets.push(target);
        }
    }
    sort_and_dedup_cleanup_targets(&mut selection.targets);
    selection.exclusions.sort_by(|left, right| {
        left.identity
            .cmp(&right.identity)
            .then(left.reason.cmp(right.reason))
    });
    Ok(selection)
}

fn privacy_exclusions_json(exclusions: &[PrivacyTargetExclusion]) -> Vec<serde_json::Value> {
    exclusions
        .iter()
        .map(|exclusion| {
            serde_json::json!({
                "identity": exclusion.identity,
                "path": exclusion.path,
                "reason": exclusion.reason,
            })
        })
        .collect()
}

fn measure_privacy_file_category(
    category: &'static str,
    path: Option<PathBuf>,
    retention_warning: &'static str,
    max_depth: usize,
    max_entries: usize,
    selected_cleanup_targets: &[String],
    cancel_requested: Option<std::sync::Arc<std::sync::atomic::AtomicBool>>,
) -> anyhow::Result<serde_json::Value> {
    let Some(path) = path else {
        let selected_targets = select_automatic_cleanup_targets(&[], selected_cleanup_targets)?;
        return Ok(serde_json::json!({
            "category": category,
            "category_kind": "file",
            "account_scope": "current_user",
            "path": serde_json::Value::Null,
            "present": false,
            "presence_detail": "category base path environment variable is unavailable",
            "logical_bytes": 0,
            "reclaimable_bytes": 0,
            "entries": 0,
            "approval_fingerprint": cleanup_target_set_fingerprint(&selected_targets),
            "approved_target_count": selected_targets.len(),
            "automatic_candidate_count": 0,
            "target_identity_preview": Vec::<String>::new(),
            "selected_target_identities": selected_targets.iter().map(cleanup_target_identity).collect::<Vec<_>>(),
            "excluded_target_count": 0,
            "excluded_target_preview": Vec::<serde_json::Value>::new(),
            "issues": Vec::<String>::new(),
            "truncated": false,
            "cancelled": false,
            "content_enumerated": false,
            "read_only": true,
            "retention_warning": retention_warning,
        }));
    };
    if !path.exists() {
        let selected_targets = select_automatic_cleanup_targets(&[], selected_cleanup_targets)?;
        return Ok(serde_json::json!({
            "category": category,
            "category_kind": "file",
            "account_scope": "current_user",
            "path": path,
            "present": false,
            "presence_detail": "category location is absent",
            "logical_bytes": 0,
            "reclaimable_bytes": 0,
            "entries": 0,
            "approval_fingerprint": cleanup_target_set_fingerprint(&selected_targets),
            "approved_target_count": selected_targets.len(),
            "automatic_candidate_count": 0,
            "target_identity_preview": Vec::<String>::new(),
            "selected_target_identities": selected_targets.iter().map(cleanup_target_identity).collect::<Vec<_>>(),
            "excluded_target_count": 0,
            "excluded_target_preview": Vec::<serde_json::Value>::new(),
            "issues": Vec::<String>::new(),
            "truncated": false,
            "cancelled": false,
            "content_enumerated": false,
            "read_only": true,
            "retention_warning": retention_warning,
        }));
    }
    let report = wcleaner_scanner::scan_file_roots(&wcleaner_scanner::FileScanOptions {
        roots: vec![wcleaner_scanner::FileScanRoot::owned_install_path(
            &path,
            "privacy history category",
        )],
        intensity: wcleaner_core::ScanIntensity::Safe,
        custom_exclusions: vec![],
        max_depth,
        max_entries,
        cancel_after_entries: None,
        cancel_requested,
    });
    let target_selection = privacy_cleanup_targets_for_path(&path)?;
    let exact_targets = target_selection.targets;
    let selected_targets =
        select_automatic_cleanup_targets(&exact_targets, selected_cleanup_targets)?;
    Ok(serde_json::json!({
        "category": category,
        "category_kind": "file",
        "account_scope": "current_user",
        "path": path,
        "present": true,
        "presence_detail": "category location is present",
        "logical_bytes": report.candidates.iter().map(|candidate| candidate.logical_bytes).sum::<u64>(),
        "reclaimable_bytes": wcleaner_scanner::total_reclaimable_bytes(&report),
        "entries": report.candidates.len(),
        "approval_fingerprint": cleanup_target_set_fingerprint(&selected_targets),
        "approved_target_count": selected_targets.len(),
        "automatic_candidate_count": exact_targets.len(),
        "target_identity_preview": exact_targets.iter().take(100).map(cleanup_target_identity).collect::<Vec<_>>(),
        "selected_target_identities": selected_targets.iter().map(cleanup_target_identity).collect::<Vec<_>>(),
        "excluded_target_count": target_selection.exclusions.len(),
        "excluded_target_preview": privacy_exclusions_json(&target_selection.exclusions).into_iter().take(100).collect::<Vec<_>>(),
        "issues": report.issues,
        "truncated": report.truncated,
        "cancelled": report.cancelled,
        "content_enumerated": true,
        "read_only": true,
        "retention_warning": retention_warning,
    }))
}

const PRIVACY_REGISTRY_MAX_ENTRIES: usize = 20_000;

#[derive(Clone, Debug, Default)]
struct RegistryPrivacyTargetCollection {
    targets: Vec<wcleaner_core::CleanupTarget>,
    key_summaries: Vec<serde_json::Value>,
    issues: Vec<String>,
    truncated: bool,
}

fn append_registry_value_targets(
    collection: &mut RegistryPrivacyTargetCollection,
    key_path: &str,
    max_entries: usize,
) {
    let value_names = match wcleaner_windows::registry_value_names_if_present(
        &wcleaner_core::RegistryView::X64,
        key_path,
    ) {
        Ok(Some(value_names)) => value_names,
        Ok(None) => return,
        Err(error) => {
            collection
                .issues
                .push(format!("{key_path} value enumeration failed: {error}"));
            return;
        }
    };
    let discovered_value_count = value_names.len();
    let mut value_names = value_names;
    value_names.sort_by_key(|name| name.to_ascii_lowercase());
    let remaining = max_entries.saturating_sub(collection.targets.len());
    if value_names.len() > remaining {
        collection.truncated = true;
        value_names.truncate(remaining);
    }
    for value_name in &value_names {
        collection
            .targets
            .push(wcleaner_core::CleanupTarget::RegistryValue {
                key_path: key_path.into(),
                value_name: value_name.clone(),
                view: wcleaner_core::RegistryView::X64,
            });
    }
    collection.key_summaries.push(serde_json::json!({
        "key_path": key_path,
        "discovered_value_count": discovered_value_count,
        "previewed_value_count": value_names.len(),
        "content_enumerated": false,
    }));
}

fn collect_windows_registry_privacy_targets(
    location: WindowsPrivacyCategoryLocation,
    registry_roots: &PrivacyRegistryRoots,
    max_entries: usize,
) -> RegistryPrivacyTargetCollection {
    let mut collection = RegistryPrivacyTargetCollection::default();
    let comdlg32 = format!(
        r"{}\Software\Microsoft\Windows\CurrentVersion\Explorer\ComDlg32",
        registry_roots.user_root
    );
    let mut key_paths = Vec::new();
    match location {
        WindowsPrivacyCategoryLocation::CommonDialogOpenSave => {
            for leaf in ["OpenSavePidlMRU", "OpenSaveMRU"] {
                let root_key = format!(r"{comdlg32}\{leaf}");
                match wcleaner_windows::registry_subkey_names_if_present(
                    &wcleaner_core::RegistryView::X64,
                    &root_key,
                ) {
                    Ok(Some(mut subkeys)) => {
                        subkeys.sort_by_key(|name| name.to_ascii_lowercase());
                        key_paths.push(root_key.clone());
                        for subkey in subkeys {
                            if key_paths.len() >= max_entries {
                                collection.truncated = true;
                                break;
                            }
                            key_paths.push(format!(r"{root_key}\{subkey}"));
                        }
                    }
                    Ok(None) => {}
                    Err(error) => collection
                        .issues
                        .push(format!("{root_key} subkey enumeration failed: {error}")),
                }
            }
        }
        WindowsPrivacyCategoryLocation::CommonDialogLastVisited => {
            for leaf in [
                "LastVisitedPidlMRU",
                "LastVisitedPidlMRULegacy",
                "LastVisitedMRU",
            ] {
                key_paths.push(format!(r"{comdlg32}\{leaf}"));
            }
        }
        WindowsPrivacyCategoryLocation::Directory { .. } => {
            unreachable!("registry privacy target collection received a filesystem category")
        }
    }
    key_paths.sort_by_key(|path| path.to_ascii_lowercase());
    key_paths.dedup_by(|left, right| left.eq_ignore_ascii_case(right));
    for key_path in key_paths {
        if collection.targets.len() >= max_entries {
            collection.truncated = true;
            break;
        }
        append_registry_value_targets(&mut collection, &key_path, max_entries);
    }
    sort_and_dedup_cleanup_targets(&mut collection.targets);
    collection.issues.sort();
    collection.issues.dedup();
    collection
}

fn measure_windows_registry_privacy_category(
    definition: &WindowsPrivacyCategoryDefinition,
    registry_roots: &PrivacyRegistryRoots,
    selected_cleanup_targets: &[String],
) -> anyhow::Result<serde_json::Value> {
    let collection = collect_windows_registry_privacy_targets(
        definition.location,
        registry_roots,
        PRIVACY_REGISTRY_MAX_ENTRIES,
    );
    let exact_targets = collection.targets;
    let selected_targets =
        select_automatic_cleanup_targets(&exact_targets, selected_cleanup_targets)?;
    let enumeration_complete = collection.issues.is_empty() && !collection.truncated;
    let approval_fingerprint = if enumeration_complete {
        serde_json::Value::String(cleanup_target_set_fingerprint(&selected_targets))
    } else {
        serde_json::Value::Null
    };
    Ok(serde_json::json!({
        "category": definition.name,
        "category_kind": "registry-values",
        "account_scope": "current_user",
        "present": !collection.key_summaries.is_empty(),
        "presence_detail": if collection.key_summaries.is_empty() { "no dialog-history registry keys are present" } else { "dialog-history registry keys are present" },
        "entries": exact_targets.len(),
        "approval_fingerprint": approval_fingerprint,
        "approval_available": enumeration_complete,
        "approved_target_count": selected_targets.len(),
        "automatic_candidate_count": exact_targets.len(),
        "target_identity_preview": exact_targets.iter().take(100).map(cleanup_target_identity).collect::<Vec<_>>(),
        "selected_target_identities": selected_targets.iter().map(cleanup_target_identity).collect::<Vec<_>>(),
        "registry_keys": collection.key_summaries,
        "issues": collection.issues,
        "truncated": collection.truncated,
        "enumeration_complete": enumeration_complete,
        "cancelled": false,
        "content_enumerated": false,
        "read_only": true,
        "retention_warning": definition.retention_warning,
    }))
}

fn measure_windows_privacy_category(
    definition: &WindowsPrivacyCategoryDefinition,
    registry_roots: &PrivacyRegistryRoots,
    max_depth: usize,
    max_entries: usize,
    selected_cleanup_targets: &[String],
    cancel_requested: Option<std::sync::Arc<std::sync::atomic::AtomicBool>>,
) -> anyhow::Result<serde_json::Value> {
    match definition.location {
        WindowsPrivacyCategoryLocation::Directory { variable, relative } => {
            let path = std::env::var_os(variable).map(|base| PathBuf::from(base).join(relative));
            measure_privacy_file_category(
                definition.name,
                path,
                definition.retention_warning,
                max_depth,
                max_entries,
                selected_cleanup_targets,
                cancel_requested,
            )
        }
        WindowsPrivacyCategoryLocation::CommonDialogOpenSave
        | WindowsPrivacyCategoryLocation::CommonDialogLastVisited => {
            measure_windows_registry_privacy_category(
                definition,
                registry_roots,
                selected_cleanup_targets,
            )
        }
    }
}

fn ensure_registry_privacy_collection_cleanable(
    collection: &RegistryPrivacyTargetCollection,
    category: &str,
) -> anyhow::Result<()> {
    if collection.truncated || !collection.issues.is_empty() {
        return Err(target_invalid(format!(
            "{category} registry enumeration is incomplete; cleanup refused until a complete read-only scan succeeds"
        )));
    }
    Ok(())
}

fn windows_registry_privacy_targets(
    category: &str,
    registry_roots: &PrivacyRegistryRoots,
) -> anyhow::Result<Option<RegistryPrivacyTargetCollection>> {
    let definitions = windows_privacy_category_definitions();
    let Some(definition) = definitions
        .iter()
        .find(|definition| definition.name == category)
    else {
        return Ok(None);
    };
    if matches!(
        definition.location,
        WindowsPrivacyCategoryLocation::CommonDialogOpenSave
            | WindowsPrivacyCategoryLocation::CommonDialogLastVisited
    ) {
        let collection = collect_windows_registry_privacy_targets(
            definition.location,
            registry_roots,
            PRIVACY_REGISTRY_MAX_ENTRIES,
        );
        ensure_registry_privacy_collection_cleanable(&collection, category)?;
        return Ok(Some(collection));
    }
    Ok(None)
}

fn office_file_mru_targets_from_keys(
    keys: &[wcleaner_windows::OfficeMruRegistryKey],
) -> anyhow::Result<Vec<wcleaner_core::CleanupTarget>> {
    let mut targets = Vec::new();
    for key in keys {
        if !key.supported_version || !key.supported_application {
            continue;
        }
        for value_name in wcleaner_windows::office_mru_history_value_names(&key.key_path)
            .map_err(|error| anyhow::anyhow!(error))?
        {
            targets.push(wcleaner_core::CleanupTarget::RegistryValue {
                key_path: key.key_path.clone(),
                value_name,
                view: wcleaner_core::RegistryView::X64,
            });
        }
    }
    sort_and_dedup_cleanup_targets(&mut targets);
    Ok(targets)
}

fn office_history_targets(
    category: &str,
    registry_roots: &PrivacyRegistryRoots,
) -> anyhow::Result<Vec<wcleaner_core::CleanupTarget>> {
    match category {
        "office-recent" => {
            let Some(base) = std::env::var_os("APPDATA") else {
                return Ok(Vec::new());
            };
            let path = PathBuf::from(base).join(r"Microsoft\Office\Recent");
            if !path.exists() {
                Ok(Vec::new())
            } else {
                Ok(privacy_cleanup_targets_for_path(&path)?.targets)
            }
        }
        "file-mru" => {
            let office_base = office_user_registry_base(registry_roots);
            let keys = wcleaner_windows::discover_office_mru_registry_keys_under(&office_base)
                .map_err(|error| anyhow::anyhow!(error))?;
            office_file_mru_targets_from_keys(&keys)
        }
        _ => Err(target_invalid(format!(
            "unsupported Office history category: {category}"
        ))),
    }
}

fn load_desktop_install_entries_for_cli(
    inventory_fixture: Option<&PathBuf>,
) -> anyhow::Result<Vec<wcleaner_core::InstallEntry>> {
    if let Some(path) = inventory_fixture {
        return wcleaner_windows::load_desktop_install_discovery_fixture(path).map_err(|error| {
            target_invalid(format!(
                "invalid desktop install discovery fixture {}: {error}",
                path.display()
            ))
        });
    }
    wcleaner_windows::discover_desktop_installs().map_err(|error| anyhow::anyhow!(error))
}

fn load_store_app_inventory_for_cli(
    inventory_fixture: Option<&PathBuf>,
    query: &wcleaner_windows::StoreAppInventoryQuery,
) -> anyhow::Result<wcleaner_windows::StoreAppInventory> {
    if let Some(path) = inventory_fixture {
        return wcleaner_windows::load_store_app_inventory_fixture(path).map_err(|error| {
            target_invalid(format!(
                "invalid store app inventory fixture {}: {error}",
                path.display()
            ))
        });
    }
    wcleaner_windows::discover_store_app_inventory(query).map_err(|error| anyhow::anyhow!(error))
}

fn load_store_app_entries_for_cli(
    inventory_fixture: Option<&PathBuf>,
) -> anyhow::Result<Vec<wcleaner_windows::StoreAppEntry>> {
    let inventory = load_store_app_inventory_for_cli(
        inventory_fixture,
        &wcleaner_windows::StoreAppInventoryQuery::current_user(),
    )?;
    wcleaner_windows::current_user_store_app_entries(&inventory)
        .map_err(|error| anyhow::anyhow!(error))
}

struct CompiledWildcardPatterns {
    patterns: Vec<wcleaner_exporters::WildcardPattern>,
}

impl CompiledWildcardPatterns {
    fn new(patterns: &[String]) -> Self {
        Self {
            patterns: patterns
                .iter()
                .map(|pattern| wcleaner_exporters::WildcardPattern::parse(pattern))
                .collect(),
        }
    }

    fn is_empty(&self) -> bool {
        self.patterns.is_empty()
    }

    fn matches_any(&self, text: &str) -> bool {
        self.patterns.iter().any(|pattern| pattern.matches(text))
    }
}

fn store_app_matches(
    entry: &wcleaner_windows::StoreAppEntry,
    patterns: &CompiledWildcardPatterns,
) -> bool {
    patterns.is_empty()
        || patterns.matches_any(&entry.name)
        || patterns.matches_any(&entry.package_full_name)
        || patterns.matches_any(&entry.package_family_name)
        || patterns.matches_any(&entry.publisher)
        || entry
            .install_location
            .as_deref()
            .is_some_and(|path| patterns.matches_any(path))
}

fn store_app_export_row(entry: &wcleaner_windows::StoreAppEntry) -> Vec<String> {
    vec![
        wcleaner_windows::store_app_identity_sha256(entry),
        entry.name.clone(),
        entry.package_full_name.clone(),
        entry.version.clone(),
        entry.publisher.clone(),
        entry.install_location.clone().unwrap_or_default(),
        entry.framework.to_string(),
        entry.resource_package.to_string(),
        entry.non_removable.to_string(),
        entry.system_app.to_string(),
        entry.signature_kind.to_string(),
        entry.dependencies.join(";"),
        entry.package_family_name.clone(),
        entry.architecture.clone(),
        entry.publisher_id.clone(),
        entry.resource_id.clone(),
        entry.bundle.to_string(),
        entry.optional.to_string(),
        entry.development_mode.to_string(),
        entry
            .status_ok
            .map(|status| status.to_string())
            .unwrap_or_default(),
        entry.status_details.join(";"),
        entry.non_removable_known.to_string(),
    ]
}

const STORE_APP_EXPORT_HEADERS: [&str; 22] = [
    "Identity SHA256",
    "Name",
    "Package Full Name",
    "Version",
    "Publisher",
    "Install Location",
    "Framework",
    "Resource Package",
    "Non Removable",
    "System App",
    "Signature Kind",
    "Dependencies",
    "Package Family Name",
    "Architecture",
    "Publisher Id",
    "Resource Id",
    "Bundle",
    "Optional",
    "Development Mode",
    "Status OK",
    "Status Details",
    "Non Removable Evidence",
];

fn inventory_matches(
    entry: &wcleaner_core::InstallEntry,
    patterns: &CompiledWildcardPatterns,
) -> bool {
    if patterns.is_empty() {
        return true;
    }
    let optional_fields = [
        entry.version.as_deref(),
        entry.publisher.as_deref(),
        entry.install_location.as_deref(),
        entry.uninstall_command.as_deref(),
        entry.registry_key.as_deref(),
        entry.product_id.as_deref(),
    ];
    patterns.matches_any(&entry.stable_id)
        || patterns.matches_any(&entry.display_name)
        || optional_fields
            .iter()
            .flatten()
            .any(|value| patterns.matches_any(value))
}

fn inventory_name_matches(
    entry: &wcleaner_core::InstallEntry,
    patterns: &CompiledWildcardPatterns,
) -> bool {
    patterns.is_empty() || patterns.matches_any(&entry.display_name)
}

#[derive(Clone, ValueEnum)]
enum ExportFormat {
    Json,
    Txt,
    Html,
    Xls,
}

#[derive(serde::Serialize)]
struct HistoryExportItem {
    item_key: String,
    state: String,
    updated_epoch_seconds: u64,
    #[serde(skip_serializing_if = "Option::is_none")]
    target: Option<serde_json::Value>,
    #[serde(skip_serializing_if = "Option::is_none")]
    package_outcome: Option<serde_json::Value>,
}

#[derive(serde::Serialize)]
struct HistoryExportEvidence {
    transition: String,
    payload: serde_json::Value,
    created_epoch_seconds: u64,
}

#[derive(serde::Serialize)]
struct HistoryExportOperation {
    operation_id: String,
    module: String,
    account_scope: String,
    state: String,
    created_epoch_seconds: u64,
    updated_epoch_seconds: u64,
    file_backup_ids: Vec<String>,
    registry_backup_ids: Vec<String>,
    reclaimed_bytes: u64,
    total_items: usize,
    failed_items: usize,
    unfinished_items: usize,
    item_state_counts: std::collections::BTreeMap<String, usize>,
    items: Vec<HistoryExportItem>,
    #[serde(skip_serializing_if = "std::ops::Not::not")]
    items_truncated: bool,
    #[serde(skip_serializing_if = "Vec::is_empty")]
    journal_evidence: Vec<HistoryExportEvidence>,
}

fn export_history_summaries(
    history: &[wcleaner_storage::OperationHistorySummary],
) -> Vec<HistoryExportOperation> {
    history
        .iter()
        .map(|operation| {
            let failed_items = operation
                .item_state_counts
                .get("failed")
                .copied()
                .unwrap_or(0);
            let unfinished_items = ["pending", "in_progress", "interrupted", "pending_restart"]
                .iter()
                .map(|state| {
                    operation
                        .item_state_counts
                        .get(*state)
                        .copied()
                        .unwrap_or(0)
                })
                .sum();
            HistoryExportOperation {
                operation_id: operation.operation_id.clone(),
                module: operation.module.clone(),
                account_scope: operation.account_scope.clone(),
                state: operation.state.clone(),
                created_epoch_seconds: operation.created_epoch_seconds,
                updated_epoch_seconds: operation.updated_epoch_seconds,
                file_backup_ids: Vec::new(),
                registry_backup_ids: Vec::new(),
                reclaimed_bytes: 0,
                total_items: operation.total_items,
                failed_items,
                unfinished_items,
                item_state_counts: operation.item_state_counts.clone(),
                items: operation
                    .preview_items
                    .iter()
                    .map(|item| HistoryExportItem {
                        item_key: item.item_key.clone(),
                        state: item.state.clone(),
                        updated_epoch_seconds: item.updated_epoch_seconds,
                        package_outcome: None,
                        target: None,
                    })
                    .collect(),
                items_truncated: operation.total_items > operation.preview_items.len(),
                journal_evidence: Vec::new(),
            }
        })
        .collect()
}

fn export_history(
    history: &[wcleaner_storage::OperationHistoryRecord],
    include_targets: bool,
) -> Vec<HistoryExportOperation> {
    history
        .iter()
        .map(|operation| {
            let mut item_state_counts = std::collections::BTreeMap::new();
            for item in &operation.items {
                *item_state_counts.entry(item.state.clone()).or_insert(0) += 1;
            }
            let failed_items = item_state_counts.get("failed").copied().unwrap_or(0);
            let unfinished_items = ["pending", "in_progress", "interrupted", "pending_restart"]
                .iter()
                .map(|state| item_state_counts.get(*state).copied().unwrap_or(0))
                .sum();
            HistoryExportOperation {
                operation_id: operation.operation_id.clone(),
                module: operation.module.clone(),
                account_scope: operation.account_scope.clone(),
                state: operation.state.clone(),
                created_epoch_seconds: operation.created_epoch_seconds,
                updated_epoch_seconds: operation.updated_epoch_seconds,
                file_backup_ids: Vec::new(),
                registry_backup_ids: Vec::new(),
                reclaimed_bytes: 0,
                total_items: operation.items.len(),
                failed_items,
                unfinished_items,
                item_state_counts,
                items_truncated: false,
                journal_evidence: Vec::new(),
                items: operation
                    .items
                    .iter()
                    .map(|item| HistoryExportItem {
                        item_key: item.item_key.clone(),
                        state: item.state.clone(),
                        updated_epoch_seconds: item.updated_epoch_seconds,
                        package_outcome: (include_targets
                            && operation.module == "WindowsApps"
                            && matches!(item.state.as_str(), "failed" | "skipped" | "completed"))
                        .then(|| serde_json::from_str(&item.payload_json).ok())
                        .flatten(),
                        target: include_targets
                            .then(|| serde_json::from_str(&item.target_json).ok())
                            .flatten(),
                    })
                    .collect(),
            }
        })
        .collect()
}

fn attach_journal_evidence(
    store: &wcleaner_storage::ReadOnlyStore,
    operations: &mut [HistoryExportOperation],
    include_details: bool,
) -> Result<(), anyhow::Error> {
    if !include_details {
        return Ok(());
    }
    let operation_ids = operations
        .iter()
        .map(|operation| operation.operation_id.clone())
        .collect::<Vec<_>>();
    let mut journals = store.operation_journal_entries_for_ids(&operation_ids)?;
    for operation in operations {
        operation.journal_evidence = journals
            .remove(&operation.operation_id)
            .unwrap_or_default()
            .into_iter()
            .filter(|entry| entry.transition.starts_with("evidence:"))
            .map(|entry| {
                Ok(HistoryExportEvidence {
                    payload: serde_json::from_str(&entry.payload_json)?,
                    transition: entry.transition,
                    created_epoch_seconds: entry.created_epoch_seconds,
                })
            })
            .collect::<Result<Vec<_>, anyhow::Error>>()?;
    }
    Ok(())
}

fn apply_backup_links(
    operations: &mut [HistoryExportOperation],
    file_backups: &[wcleaner_backup::BackupManifest],
    registry_backups: &[wcleaner_backup::registry::RegistryBackupManifest],
) {
    let mut files_by_operation =
        std::collections::BTreeMap::<&str, Vec<&wcleaner_backup::BackupManifest>>::new();
    let mut reclaimed_by_operation = std::collections::BTreeMap::<&str, u64>::new();
    for manifest in file_backups {
        files_by_operation
            .entry(manifest.operation_id.as_str())
            .or_default()
            .push(manifest);
        let bytes = manifest
            .entries
            .iter()
            .filter(|entry| !entry.is_directory)
            .map(|entry| entry.size_bytes)
            .sum::<u64>();
        let total = reclaimed_by_operation
            .entry(manifest.operation_id.as_str())
            .or_default();
        *total = total.saturating_add(bytes);
    }
    let mut registry_by_operation = std::collections::BTreeMap::<
        &str,
        Vec<&wcleaner_backup::registry::RegistryBackupManifest>,
    >::new();
    for manifest in registry_backups {
        registry_by_operation
            .entry(manifest.operation_id.as_str())
            .or_default()
            .push(manifest);
    }
    for operation in operations {
        if let Some(manifests) = files_by_operation.get(operation.operation_id.as_str()) {
            operation
                .file_backup_ids
                .extend(manifests.iter().map(|manifest| manifest.backup_id.clone()));
            if let Some(bytes) = reclaimed_by_operation.get(operation.operation_id.as_str()) {
                operation.reclaimed_bytes = operation.reclaimed_bytes.saturating_add(*bytes);
            }
        }
        if let Some(manifests) = registry_by_operation.get(operation.operation_id.as_str()) {
            operation
                .registry_backup_ids
                .extend(manifests.iter().map(|manifest| manifest.backup_id.clone()));
        }
        operation.file_backup_ids.sort();
        operation.registry_backup_ids.sort();
    }
}

fn attach_backup_links(
    operations: &mut [HistoryExportOperation],
    vault: &std::path::Path,
) -> Result<(), anyhow::Error> {
    let file_catalog = wcleaner_backup::list_file_backups_unverified(vault)?;
    let registry_catalog = wcleaner_backup::registry::list_registry_backups_unverified(vault)?;
    apply_backup_links(operations, &file_catalog.backups, &registry_catalog.backups);
    Ok(())
}

fn history_text(operations: &[HistoryExportOperation]) -> String {
    let mut output = String::new();
    for operation in operations {
        output.push_str(&format!(
            "operation={} module={} scope={} state={} created={} updated={}
",
            escape_text(&operation.operation_id),
            escape_text(&operation.module),
            escape_text(&operation.account_scope),
            escape_text(&operation.state),
            operation.created_epoch_seconds,
            operation.updated_epoch_seconds,
        ));
        if !operation.file_backup_ids.is_empty() || !operation.registry_backup_ids.is_empty() {
            output.push_str(&format!(
                "  file_backups={} registry_backups={} reclaimed_bytes={}
",
                escape_text(&operation.file_backup_ids.join(",")),
                escape_text(&operation.registry_backup_ids.join(",")),
                operation.reclaimed_bytes,
            ));
        }
        output.push_str(&format!(
            "  items_total={} items_failed={} items_unfinished={}
",
            operation.total_items, operation.failed_items, operation.unfinished_items,
        ));
        for item in &operation.items {
            output.push_str(&format!(
                "  item={} state={} updated={}
",
                escape_text(&item.item_key),
                escape_text(&item.state),
                item.updated_epoch_seconds,
            ));
        }
    }
    output
}

fn history_table_export(operations: &[HistoryExportOperation], html: bool) -> String {
    const HEADERS: [&str; 12] = [
        "operation_id",
        "module",
        "account_scope",
        "state",
        "created_epoch_seconds",
        "updated_epoch_seconds",
        "items_total",
        "items_failed",
        "items_unfinished",
        "reclaimed_bytes",
        "file_backup_ids",
        "registry_backup_ids",
    ];
    let rows = operations
        .iter()
        .map(|operation| {
            vec![
                operation.operation_id.clone(),
                operation.module.clone(),
                operation.account_scope.clone(),
                operation.state.clone(),
                operation.created_epoch_seconds.to_string(),
                operation.updated_epoch_seconds.to_string(),
                operation.total_items.to_string(),
                operation.failed_items.to_string(),
                operation.unfinished_items.to_string(),
                operation.reclaimed_bytes.to_string(),
                operation.file_backup_ids.join(";"),
                operation.registry_backup_ids.join(";"),
            ]
        })
        .collect::<Vec<_>>();
    wcleaner_exporters::export_table(
        &HEADERS,
        &rows,
        if html {
            wcleaner_exporters::InventoryExportFormat::Html
        } else {
            wcleaner_exporters::InventoryExportFormat::Xls
        },
    )
}

fn escape_text(value: &str) -> String {
    let mut escaped = String::new();
    for character in value.chars() {
        match character {
            '\\' => escaped.push_str("\\\\"),
            '\n' => escaped.push_str("\\n"),
            '\r' => escaped.push_str("\\r"),
            '\t' => escaped.push_str("\\t"),
            character if character.is_control() => {
                escaped.push_str(&format!("\\u{{{:04x}}}", character as u32));
            }
            character => escaped.push(character),
        }
    }
    escaped
}

const EXIT_OPERATIONAL_FAILURE: u8 = 1;
const EXIT_SYNTAX_ERROR: u8 = 2;
const EXIT_APPROVAL_REQUIRED: u8 = 3;
const EXIT_TARGET_INVALID: u8 = 4;
const EXIT_BLOCKED_BY_STATE: u8 = 5;
const EXIT_CANCELLED: u8 = 6;

#[derive(Debug)]
struct CliExitError {
    code: u8,
    message: String,
}

impl std::fmt::Display for CliExitError {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str(&self.message)
    }
}

impl std::error::Error for CliExitError {}

fn cli_exit_error(code: u8, message: impl Into<String>) -> anyhow::Error {
    CliExitError {
        code,
        message: message.into(),
    }
    .into()
}

fn operational_trace_error(message: impl Into<String>) -> anyhow::Error {
    anyhow::anyhow!(message.into())
}

fn approval_required(message: impl Into<String>) -> anyhow::Error {
    cli_exit_error(EXIT_APPROVAL_REQUIRED, message)
}

fn target_invalid(message: impl Into<String>) -> anyhow::Error {
    cli_exit_error(EXIT_TARGET_INVALID, message)
}

fn blocked_by_state(message: impl Into<String>) -> anyhow::Error {
    cli_exit_error(EXIT_BLOCKED_BY_STATE, message)
}

fn resolve_operation_rollback_selection(
    database: &std::path::Path,
    vault: &std::path::Path,
    operation_id: &str,
    backup_ids: &[String],
    item_keys: &[String],
) -> Result<Option<Vec<String>>, anyhow::Error> {
    if backup_ids.is_empty() && item_keys.is_empty() {
        return Ok(None);
    }
    let store = wcleaner_storage::ReadOnlyStore::open_existing(database)
        .map_err(|error| target_invalid(error.to_string()))?;
    let registry_io = wcleaner_windows::WindowsRegistryBackupIo::default();
    let preview = wcleaner_backup::manager::inspect_operation_rollback(
        &store,
        vault,
        operation_id,
        None,
        &registry_io,
    )
    .map_err(backup_manager_cli_error)?;
    let mut selected = std::collections::BTreeSet::new();
    for backup_id in backup_ids {
        if !preview
            .backups
            .iter()
            .any(|backup| &backup.backup_id == backup_id)
        {
            return Err(target_invalid(format!(
                "rollback backup selection is unknown for operation {operation_id}: {backup_id}"
            )));
        }
        selected.insert(backup_id.clone());
    }
    for item_key in item_keys {
        let matches = preview
            .backups
            .iter()
            .filter(|backup| backup.item_key.as_deref() == Some(item_key.as_str()))
            .map(|backup| backup.backup_id.clone())
            .collect::<Vec<_>>();
        if matches.len() != 1 {
            return Err(target_invalid(format!(
                "rollback item selection is unknown or ambiguous for operation {operation_id}: {item_key}"
            )));
        }
        selected.extend(matches);
    }
    Ok(Some(selected.into_iter().collect()))
}

fn backup_manager_cli_error(error: wcleaner_backup::manager::BackupManagerError) -> anyhow::Error {
    let message = error.to_string();
    match error {
        wcleaner_backup::manager::BackupManagerError::MissingOperation(_)
        | wcleaner_backup::manager::BackupManagerError::UnknownBackupSelection { .. } => {
            target_invalid(message)
        }
        other => anyhow::Error::new(other),
    }
}

fn engine_execution_error(error: wcleaner_engine::EngineError) -> anyhow::Error {
    match error {
        wcleaner_engine::EngineError::RestorePointUnavailable(_) => blocked_by_state(format!(
            "{error}; explicit fallback requires --allow-restore-point-unavailable after reviewing the risk"
        )),
        wcleaner_engine::EngineError::RestorePointBoundary(_)
        | wcleaner_engine::EngineError::InvalidResumeState(_) => {
            blocked_by_state(error.to_string())
        }
        wcleaner_engine::EngineError::MissingOperation(_) => target_invalid(error.to_string()),
        other => anyhow::Error::new(other),
    }
}

fn operation_cancelled(message: impl Into<String>) -> anyhow::Error {
    cli_exit_error(EXIT_CANCELLED, message)
}

fn connect_elevated_executor(
    plan: &wcleaner_core::OperationPlan,
    approval: &wcleaner_core::Approval,
    now: u64,
) -> anyhow::Result<wcleaner_engine::ElevatedItemExecutor> {
    wcleaner_engine::ElevatedItemExecutor::connect_with_error(plan, approval, now)
        .map_err(elevated_connect_failure)
}

fn elevated_connect_failure(error: wcleaner_windows::ElevatedIpcError) -> anyhow::Error {
    match error {
        wcleaner_windows::ElevatedIpcError::Launch(
            wcleaner_windows::ElevatedLaunchError::Cancelled,
        ) => operation_cancelled("elevated helper launch was cancelled; no operation started"),
        wcleaner_windows::ElevatedIpcError::Launch(
            wcleaner_windows::ElevatedLaunchError::WorkerMissing(path),
        ) => blocked_by_state(format!(
            "elevated worker executable is missing at {}; reinstall or repair WCleaner before retrying",
            path.display()
        )),
        wcleaner_windows::ElevatedIpcError::Timeout => blocked_by_state(
            "timed out waiting for elevated worker IPC; no operation outcome was reported",
        ),
        error => anyhow::Error::msg(error.to_string()),
    }
}

fn collect_execution_outcome(
    value: &serde_json::Value,
    cancelled: &mut bool,
    failed_items: &mut u64,
) {
    match value {
        serde_json::Value::Object(object) => {
            if object.get("cancelled").and_then(serde_json::Value::as_bool) == Some(true) {
                *cancelled = true;
            }
            if let Some(failed) = object
                .get("failed_items")
                .and_then(serde_json::Value::as_u64)
            {
                *failed_items = failed_items.saturating_add(failed);
            }
            for child in object.values() {
                collect_execution_outcome(child, cancelled, failed_items);
            }
        }
        serde_json::Value::Array(items) => {
            for child in items {
                collect_execution_outcome(child, cancelled, failed_items);
            }
        }
        _ => {}
    }
}

fn print_operation_output(output: &impl serde::Serialize) -> anyhow::Result<()> {
    let value = serde_json::to_value(output)?;
    {
        use std::io::Write as _;
        let stdout = std::io::stdout();
        let mut lock = stdout.lock();
        serde_json::to_writer_pretty(&mut lock, &value)?;
        writeln!(lock)?;
    }
    let mut cancelled = false;
    let mut failed_items = 0;
    collect_execution_outcome(&value, &mut cancelled, &mut failed_items);
    if cancelled {
        return Err(operation_cancelled(
            "operation was cancelled; review the machine-readable output before retrying",
        ));
    }
    if failed_items > 0 {
        return Err(cli_exit_error(
            EXIT_OPERATIONAL_FAILURE,
            format!("operation completed with {failed_items} failed item(s)"),
        ));
    }
    Ok(())
}

fn cli_cancellation_token() -> anyhow::Result<std::sync::Arc<std::sync::atomic::AtomicBool>> {
    use std::sync::atomic::{AtomicBool, Ordering};
    use std::sync::{Arc, Mutex, OnceLock, Weak};

    static TOKENS: OnceLock<Mutex<Vec<Weak<AtomicBool>>>> = OnceLock::new();
    static HANDLER_INSTALLED: OnceLock<()> = OnceLock::new();

    let registry = TOKENS.get_or_init(|| Mutex::new(Vec::new()));
    if HANDLER_INSTALLED.get().is_none() {
        ctrlc::set_handler(move || {
            if let Some(registry) = TOKENS.get()
                && let Ok(tokens) = registry.lock()
            {
                for token in tokens.iter().filter_map(Weak::upgrade) {
                    token.store(true, Ordering::Release);
                }
            }
        })?;
        let _ = HANDLER_INSTALLED.set(());
    }
    let token = Arc::new(AtomicBool::new(false));
    registry
        .lock()
        .map_err(|_| anyhow::anyhow!("cancellation token registry is poisoned"))?
        .push(Arc::downgrade(&token));
    Ok(token)
}

fn print_complete_ndjson_lines(pending: &mut Vec<u8>) {
    let mut consumed = 0usize;
    while let Some(relative) = pending[consumed..].iter().position(|byte| *byte == b'\n') {
        let end = consumed + relative;
        let mut line_end = end;
        if line_end > consumed && pending[line_end - 1] == b'\r' {
            line_end -= 1;
        }
        println!("{}", String::from_utf8_lossy(&pending[consumed..line_end]));
        consumed = end + 1;
    }
    if consumed > 0 {
        pending.drain(..consumed);
    }
}

fn emit_cli_stream_event(enabled: bool, event: &serde_json::Value) {
    if !enabled {
        return;
    }
    let Ok(line) = serde_json::to_string(event) else {
        return;
    };
    use std::io::Write as _;
    let mut stdout = std::io::stdout().lock();
    if writeln!(stdout, "{line}").is_ok() {
        let _ = stdout.flush();
    }
}

fn cli_error_class(code: u8) -> &'static str {
    match code {
        EXIT_SYNTAX_ERROR => "syntax_error",
        EXIT_APPROVAL_REQUIRED => "approval_required",
        EXIT_TARGET_INVALID => "target_invalid",
        EXIT_BLOCKED_BY_STATE => "blocked_by_state",
        EXIT_CANCELLED => "cancelled",
        _ => "operational_failure",
    }
}

#[derive(Debug)]
struct UpdateManifestTrust {
    key_id: Option<String>,
    verifying_key: Option<String>,
    allow_unsigned: bool,
}

/// Resolve an update manifest document into a validated manifest, enforcing
/// the signature trust chain. Signed wrappers must verify against the pinned
/// key; bare unsigned manifests are rejected unless the operator explicitly
/// overrides, because unsigned manifests are attacker-replaceable metadata.
fn resolve_update_manifest(
    source: &str,
    trust: &UpdateManifestTrust,
) -> anyhow::Result<wcleaner_core::update::UpdateManifest> {
    let text = fetch_update_manifest_text(source)?;
    if wcleaner_core::update::is_signed_update_manifest(&text) {
        let key_id = trust
            .key_id
            .as_deref()
            .ok_or_else(|| target_invalid("signed update manifest requires --update-key-id"))?;
        let verifying_key = trust.verifying_key.as_deref().ok_or_else(|| {
            target_invalid("signed update manifest requires --update-verifying-key")
        })?;
        return wcleaner_core::update::verify_signed_update_manifest(&text, key_id, verifying_key)
            .map_err(|error| {
                operational_trace_error(format!("signed update manifest rejected: {error}"))
            });
    }
    if !trust.allow_unsigned {
        return Err(target_invalid(
            "update manifest is unsigned; refusing to trust attacker-replaceable metadata (use a signed manifest or explicit --allow-unsigned-manifest for development)",
        ));
    }
    wcleaner_core::update::parse_update_manifest(&text)
        .map_err(|error| target_invalid(format!("update manifest rejected: {error}")))
}

fn fetch_update_manifest_text(source: &str) -> anyhow::Result<String> {
    if source.starts_with("https://") {
        let agent = ureq::Agent::config_builder()
            .timeout_global(Some(std::time::Duration::from_secs(15)))
            .tls_config(
                ureq::tls::TlsConfig::builder()
                    .provider(ureq::tls::TlsProvider::NativeTls)
                    .root_certs(ureq::tls::RootCerts::PlatformVerifier)
                    .build(),
            )
            .build()
            .new_agent();
        let mut response = agent.get(source).call().map_err(|error| {
            operational_trace_error(format!("update manifest fetch failed: {error}"))
        })?;
        Ok(response
            .body_mut()
            .with_config()
            .limit(1024 * 1024 + 16)
            .read_to_string()
            .map_err(|error| {
                operational_trace_error(format!("update manifest read failed: {error}"))
            })?)
    } else if source.starts_with("http://") {
        Err(target_invalid("update manifest url must use https"))
    } else {
        std::fs::read_to_string(source)
            .map_err(|error| target_invalid(format!("update manifest file unreadable: {error}")))
    }
}

fn validate_update_signer_thumbprint(signer_thumbprint: &str) -> anyhow::Result<()> {
    if signer_thumbprint.len() != 40
        || !signer_thumbprint
            .bytes()
            .all(|byte| byte.is_ascii_hexdigit())
    {
        return Err(target_invalid(
            "--signer-thumbprint must be a 40-character hex sha1 thumbprint",
        ));
    }
    Ok(())
}

fn release_architecture() -> &'static str {
    match std::env::consts::ARCH {
        "x86_64" => "x64",
        "aarch64" => "arm64",
        other => other,
    }
}

fn select_update_package_from_manifest(
    parsed: &wcleaner_core::update::UpdateManifest,
    signer_thumbprint: &str,
) -> Option<wcleaner_core::update::UpdatePackage> {
    let architecture = release_architecture();
    let signer = signer_thumbprint.to_ascii_lowercase();
    let current = wcleaner_core::update::parse_version(env!("CARGO_PKG_VERSION"))?;
    let os_build = wcleaner_windows::os_build_number().unwrap_or(0);
    let mut best: Option<(wcleaner_core::update::UpdatePackage, Vec<u64>)> = None;
    for package in &parsed.packages {
        if package.architecture != architecture
            || package.signer_thumbprint.to_ascii_lowercase() != signer
            || package.minimum_os_build > os_build
        {
            continue;
        }
        let Some(version) = wcleaner_core::update::parse_version(&package.version) else {
            continue;
        };
        if wcleaner_core::update::compare_versions(&version, &current)
            != std::cmp::Ordering::Greater
        {
            continue;
        }
        let replace = match &best {
            None => true,
            Some((_, best_version)) => {
                wcleaner_core::update::compare_versions(&version, best_version)
                    == std::cmp::Ordering::Greater
            }
        };
        if replace {
            best = Some((package.clone(), version));
        }
    }
    best.map(|(package, _)| package)
}

fn select_update_package(
    source: &str,
    signer_thumbprint: &str,
    trust: &UpdateManifestTrust,
) -> anyhow::Result<(
    wcleaner_core::update::UpdateManifest,
    wcleaner_core::update::UpdatePackage,
)> {
    validate_update_signer_thumbprint(signer_thumbprint)?;
    let parsed = resolve_update_manifest(source, trust)?;
    let package =
        select_update_package_from_manifest(&parsed, signer_thumbprint).ok_or_else(|| {
            target_invalid("no suitable update package for this architecture, signer, and OS build")
        })?;
    Ok((parsed, package))
}

const MAX_UPDATE_PACKAGE_BYTES: u64 = 512 * 1024 * 1024;

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
enum UpdatePackageKind {
    Msi,
    Exe,
}

impl UpdatePackageKind {
    fn from_url(url: &str) -> anyhow::Result<Self> {
        let path = url
            .split(['?', '#'])
            .next()
            .unwrap_or(url)
            .trim_end_matches('/')
            .to_ascii_lowercase();
        if path.ends_with(".msi") {
            Ok(Self::Msi)
        } else if path.ends_with(".exe") {
            Ok(Self::Exe)
        } else {
            Err(operational_trace_error(
                "update package kind is unsupported; signed package URL must name an .msi or .exe installer",
            ))
        }
    }

    fn extension(self) -> &'static str {
        match self {
            Self::Msi => "msi",
            Self::Exe => "exe",
        }
    }

    fn label(self) -> &'static str {
        match self {
            Self::Msi => "msi",
            Self::Exe => "exe",
        }
    }
}

fn update_package_kind_from_path(path: &std::path::Path) -> anyhow::Result<UpdatePackageKind> {
    let extension = path
        .extension()
        .and_then(|value| value.to_str())
        .map(str::to_ascii_lowercase);
    match extension.as_deref() {
        Some("msi") => Ok(UpdatePackageKind::Msi),
        Some("exe") => Ok(UpdatePackageKind::Exe),
        _ => Err(operational_trace_error(
            "update package kind is unknown; only verified .msi or .exe packages may be launched",
        )),
    }
}

fn sha256_file_hex(path: &std::path::Path) -> anyhow::Result<(u64, String)> {
    use sha2::Digest;
    use std::io::Read;
    let mut file = std::fs::File::open(path)
        .map_err(|error| operational_trace_error(format!("update package unreadable: {error}")))?;
    let size = file
        .metadata()
        .map_err(|error| {
            operational_trace_error(format!("update package metadata failed: {error}"))
        })?
        .len();
    let mut hasher = sha2::Sha256::new();
    let mut buffer = [0u8; 64 * 1024];
    let mut total = 0u64;
    loop {
        let read = file.read(&mut buffer).map_err(|error| {
            operational_trace_error(format!("update package read failed: {error}"))
        })?;
        if read == 0 {
            break;
        }
        total = total.saturating_add(read as u64);
        hasher.update(&buffer[..read]);
    }
    if total != size {
        return Err(operational_trace_error(
            "update package changed size while verification was reading it",
        ));
    }
    let hex = hasher
        .finalize()
        .iter()
        .map(|byte| format!("{byte:02x}"))
        .collect::<String>();
    Ok((total, hex))
}

fn verify_staged_update_package(
    path: &std::path::Path,
    expected_sha256: &str,
    signer_thumbprint: &str,
) -> anyhow::Result<UpdatePackageKind> {
    let kind = update_package_kind_from_path(path)?;
    let (size, hex) = sha256_file_hex(path)?;
    if size == 0 || hex != expected_sha256.to_ascii_lowercase() {
        return Err(operational_trace_error(
            "staged package hash mismatch at apply time; refusing to execute tampered bytes",
        ));
    }
    if signer_thumbprint.len() != 40
        || !signer_thumbprint
            .bytes()
            .all(|byte| byte.is_ascii_hexdigit())
    {
        return Err(target_invalid(
            "--signer-thumbprint must be a 40-character hex sha1 thumbprint",
        ));
    }
    let signature = wcleaner_windows::authenticode_signature(path).map_err(|error| {
        operational_trace_error(format!("signature verification unavailable: {error}"))
    })?;
    if !signature.valid {
        return Err(operational_trace_error(format!(
            "staged package is not validly signed (status: {}); refusing to execute",
            signature.status
        )));
    }
    let actual_thumbprint = signature.signer_thumbprint.clone().ok_or_else(|| {
        operational_trace_error("signed package carries no signer certificate thumbprint")
    })?;
    if actual_thumbprint != signer_thumbprint.to_ascii_uppercase() {
        return Err(operational_trace_error(format!(
            "signer mismatch: expected {}, package signed by {}; refusing to execute",
            signer_thumbprint.to_ascii_uppercase(),
            actual_thumbprint
        )));
    }
    Ok(kind)
}

#[derive(Clone)]
struct StagedUpdatePackage {
    version: String,
    size_bytes: u64,
    sha256: String,
    staged_path: String,
    package_kind: &'static str,
}

fn staged_update_package_json(staged: &StagedUpdatePackage) -> serde_json::Value {
    serde_json::json!({
        "outcome": "staged_and_verified",
        "version": staged.version,
        "size_bytes": staged.size_bytes,
        "sha256": staged.sha256,
        "staged_path": staged.staged_path,
        "package_kind": staged.package_kind,
        "note": "bytes verified before the staged file is published; staging itself executes nothing",
    })
}

fn stage_update_package_details(
    source: &str,
    signer_thumbprint: &str,
    trust: &UpdateManifestTrust,
) -> anyhow::Result<StagedUpdatePackage> {
    let (_manifest, package) = select_update_package(source, signer_thumbprint, trust)?;
    stage_selected_update_package(&package)
}

/// Stream a package to a temporary file beside its final path, verify the
/// exact size and SHA-256, flush it, and only then publish it by an atomic
/// rename. A failed or interrupted download never replaces `staged_path`.
fn persist_verified_update_package(
    mut reader: impl std::io::Read,
    staged_path: &std::path::Path,
    expected_size: u64,
    expected_sha256: &str,
) -> anyhow::Result<()> {
    use sha2::Digest;
    use std::io::Write;
    let staging_root = staged_path
        .parent()
        .ok_or_else(|| operational_trace_error("update staging path has no parent directory"))?;
    let mut temporary = tempfile::NamedTempFile::new_in(staging_root)
        .map_err(|error| operational_trace_error(format!("update staging file failed: {error}")))?;
    let mut hasher = sha2::Sha256::new();
    let mut total_bytes = 0u64;
    let mut buffer = [0u8; 64 * 1024];
    loop {
        let read = match reader.read(&mut buffer) {
            Ok(0) => break,
            Ok(read) => read,
            Err(error) if error.kind() == std::io::ErrorKind::Interrupted => continue,
            Err(error) => {
                return Err(operational_trace_error(format!(
                    "update package read failed: {error}"
                )));
            }
        };
        total_bytes = total_bytes.saturating_add(read as u64);
        if total_bytes > expected_size {
            break;
        }
        hasher.update(&buffer[..read]);
        temporary.write_all(&buffer[..read]).map_err(|error| {
            operational_trace_error(format!("update package staging write failed: {error}"))
        })?;
    }
    if total_bytes != expected_size {
        return Err(operational_trace_error(format!(
            "update package verification failed: size mismatch: expected {expected_size} bytes, got {}{total_bytes}",
            if total_bytes > expected_size {
                "at least "
            } else {
                ""
            }
        )));
    }
    if !wcleaner_core::hex_lower(&hasher.finalize()).eq_ignore_ascii_case(expected_sha256) {
        return Err(operational_trace_error(
            "update package verification failed: sha256 mismatch; package was not staged",
        ));
    }
    temporary.as_file().sync_all().map_err(|error| {
        operational_trace_error(format!("update package staging sync failed: {error}"))
    })?;
    temporary.persist(staged_path).map_err(|error| {
        operational_trace_error(format!(
            "update package staging write failed: {}",
            error.error
        ))
    })?;
    Ok(())
}

fn stage_selected_update_package(
    package: &wcleaner_core::update::UpdatePackage,
) -> anyhow::Result<StagedUpdatePackage> {
    let kind = UpdatePackageKind::from_url(&package.url)?;
    if !package
        .version
        .chars()
        .all(|character| character.is_ascii_alphanumeric() || matches!(character, '.' | '-'))
    {
        return Err(operational_trace_error(
            "update package version contains unsupported path characters",
        ));
    }
    if package.size_bytes == 0 || package.size_bytes > MAX_UPDATE_PACKAGE_BYTES {
        return Err(operational_trace_error(format!(
            "update package size {} bytes is outside the supported limit of {} bytes",
            package.size_bytes, MAX_UPDATE_PACKAGE_BYTES
        )));
    }
    let staging_root = std::env::var_os("LOCALAPPDATA")
        .map(std::path::PathBuf::from)
        .unwrap_or_else(std::env::temp_dir)
        .join("WCleaner")
        .join("UpdateStaging");
    std::fs::create_dir_all(&staging_root).map_err(|error| {
        operational_trace_error(format!("update staging directory failed: {error}"))
    })?;
    let staged_path = staging_root.join(format!(
        "wcleaner-update-{}.{}",
        package.version,
        kind.extension()
    ));
    let agent = ureq::Agent::config_builder()
        .timeout_global(Some(std::time::Duration::from_secs(120)))
        .tls_config(
            ureq::tls::TlsConfig::builder()
                .provider(ureq::tls::TlsProvider::NativeTls)
                .root_certs(ureq::tls::RootCerts::PlatformVerifier)
                .build(),
        )
        .build()
        .new_agent();
    let mut response = agent.get(&package.url).call().map_err(|error| {
        operational_trace_error(format!("update package download failed: {error}"))
    })?;
    let reader = response
        .body_mut()
        .with_config()
        .limit(package.size_bytes.saturating_add(16))
        .reader();
    persist_verified_update_package(reader, &staged_path, package.size_bytes, &package.sha256)?;
    Ok(StagedUpdatePackage {
        version: package.version.clone(),
        size_bytes: package.size_bytes,
        sha256: package.sha256.clone(),
        staged_path: staged_path.display().to_string(),
        package_kind: kind.label(),
    })
}

fn stage_update_package(
    source: &str,
    signer_thumbprint: &str,
    trust: &UpdateManifestTrust,
) -> anyhow::Result<serde_json::Value> {
    let staged = stage_update_package_details(source, signer_thumbprint, trust)?;
    Ok(staged_update_package_json(&staged))
}

const UPDATE_TASK_NAME: &str = "WCleanerUpdateCheck";

/// Quote one argument using the Windows command-line parsing contract. Task
/// Scheduler stores `/tr` as a command line rather than argv, so an unquoted
/// executable beneath `C:\Program Files` would be split at the first space.
fn quote_windows_command_argument(argument: &str) -> String {
    if !argument.is_empty()
        && !argument
            .chars()
            .any(|character| character.is_whitespace() || character == '"')
    {
        return argument.to_string();
    }
    let mut quoted = String::from("\"");
    let mut backslashes = 0usize;
    for character in argument.chars() {
        match character {
            '\\' => backslashes += 1,
            '"' => {
                quoted.push_str(&"\\".repeat(backslashes * 2 + 1));
                quoted.push('"');
                backslashes = 0;
            }
            _ => {
                quoted.push_str(&"\\".repeat(backslashes));
                quoted.push(character);
                backslashes = 0;
            }
        }
    }
    quoted.push_str(&"\\".repeat(backslashes * 2));
    quoted.push('"');
    quoted
}

/// Record the newest completed update check as bounded informational local
/// state. This cache is deliberately non-authoritative: a later download/apply
/// re-fetches and re-verifies the signed manifest and package. It exists so a
/// scheduled background check can surface its result in the desktop shell.
fn record_update_check_cache(
    source: &str,
    signer_thumbprint: &str,
    update_key_id: Option<&str>,
    update_verifying_key: Option<&str>,
    outcome: &wcleaner_core::update::UpdateCheckOutcome,
) -> Result<(), String> {
    let (cache_outcome, version, size_bytes, release_notes_url) = match outcome {
        wcleaner_core::update::UpdateCheckOutcome::UpdateAvailable {
            version,
            size_bytes,
            release_notes_url,
        } => (
            wcleaner_core::update::UpdateCheckCacheOutcome::UpdateAvailable,
            Some(version.clone()),
            Some(*size_bytes),
            release_notes_url.clone(),
        ),
        wcleaner_core::update::UpdateCheckOutcome::AlreadyCurrent { .. } => (
            wcleaner_core::update::UpdateCheckCacheOutcome::AlreadyCurrent,
            None,
            None,
            None,
        ),
        wcleaner_core::update::UpdateCheckOutcome::NoSuitablePackage => (
            wcleaner_core::update::UpdateCheckCacheOutcome::NoSuitablePackage,
            None,
            None,
            None,
        ),
    };
    let verifying_key_fingerprint = update_verifying_key
        .filter(|key| !key.is_empty())
        .map(|key| wcleaner_core::update::update_pin_fingerprint(&key.to_ascii_lowercase()))
        .unwrap_or_default();
    let cache = wcleaner_core::update::UpdateCheckCache {
        schema_version: wcleaner_core::update::UPDATE_CHECK_CACHE_SCHEMA_VERSION,
        outcome: cache_outcome,
        current_version: env!("CARGO_PKG_VERSION").to_string(),
        version,
        size_bytes,
        release_notes_url,
        manifest_fingerprint: wcleaner_core::update::update_source_fingerprint(source),
        signer_thumbprint: signer_thumbprint.to_ascii_lowercase(),
        update_key_id: update_key_id.unwrap_or_default().to_string(),
        verifying_key_fingerprint,
        checked_epoch_seconds: std::time::SystemTime::now()
            .duration_since(std::time::UNIX_EPOCH)
            .map(|duration| duration.as_secs())
            .unwrap_or(0),
    };
    wcleaner_core::update::save_update_check_cache(&cache)
}

/// Add honest cache visibility to an update-check result without making cache
/// persistence part of the security decision. A cache write failure only hides
/// the desktop prompt; it never changes whether the check itself succeeded.
fn with_update_check_cache_result(
    mut payload: serde_json::Value,
    cache_result: Result<(), String>,
) -> serde_json::Value {
    match cache_result {
        Ok(()) => {
            payload["update_notice_cache_written"] = serde_json::json!(true);
        }
        Err(error) => {
            payload["update_notice_cache_written"] = serde_json::json!(false);
            payload["update_notice_cache_warning"] =
                serde_json::json!(format!("desktop update notice cache unavailable: {error}"));
        }
    }
    payload
}

fn compatibility_silent_update_trust(
    settings: &wcleaner_core::settings::UiSettings,
) -> anyhow::Result<UpdateManifestTrust> {
    if settings.update_manifest_url.is_empty()
        || settings.update_signer_thumbprint.is_empty()
        || settings.update_verifying_key.is_empty()
        || settings.update_key_id.is_empty()
    {
        return Err(blocked_by_state(
            "silent update requires update_manifest_url, update_signer_thumbprint, update_verifying_key, and update_key_id in validated settings",
        ));
    }
    validate_update_signer_thumbprint(&settings.update_signer_thumbprint)?;
    Ok(UpdateManifestTrust {
        key_id: Some(settings.update_key_id.clone()),
        verifying_key: Some(settings.update_verifying_key.clone()),
        // `/update /silent` is unattended after invocation. Bare unsigned
        // manifests are attacker-replaceable metadata and are never accepted
        // on this compatibility path.
        allow_unsigned: false,
    })
}

fn run_compatibility_silent_update() -> anyhow::Result<serde_json::Value> {
    let settings = wcleaner_core::settings::load_settings();
    let trust = compatibility_silent_update_trust(&settings)?;
    let parsed = resolve_update_manifest(&settings.update_manifest_url, &trust)?;
    let outcome = wcleaner_core::update::evaluate_update(
        &parsed,
        env!("CARGO_PKG_VERSION"),
        release_architecture(),
        &settings.update_signer_thumbprint.to_ascii_lowercase(),
        wcleaner_windows::os_build_number().unwrap_or(0),
    )
    .map_err(|error| operational_trace_error(format!("update evaluation failed: {error}")))?;
    match outcome {
        wcleaner_core::update::UpdateCheckOutcome::AlreadyCurrent { current_version } => {
            Ok(serde_json::json!({
                "outcome": "already_current",
                "current_version": current_version,
                "mutation": false,
            }))
        }
        wcleaner_core::update::UpdateCheckOutcome::NoSuitablePackage => Ok(serde_json::json!({
            "outcome": "no_suitable_package",
            "mutation": false,
            "detail": "no package matches this architecture, pinned signer, and OS build",
        })),
        wcleaner_core::update::UpdateCheckOutcome::UpdateAvailable {
            version,
            size_bytes,
            release_notes_url,
        } => {
            let package = select_update_package_from_manifest(
                &parsed,
                &settings.update_signer_thumbprint,
            )
            .ok_or_else(|| {
                operational_trace_error(
                    "update evaluation selected a package but exact package resolution failed",
                )
            })?;
            let staged = stage_selected_update_package(&package)?;
            // The reference `/update /silent` invocation is itself the
            // operator's explicit destructive consent. There is no hidden
            // scheduler path here: signed manifest verification, exact size
            // and SHA-256 staging, Authenticode signer verification, rollback
            // snapshot creation, and journaled recovery all still execute
            // before launch.
            let apply = apply_staged_update(
                &staged.staged_path,
                &staged.version,
                &staged.sha256,
                true,
                true,
                &settings.update_signer_thumbprint,
            )?;
            Ok(serde_json::json!({
                "outcome": "silent_update_launched",
                "check": {
                    "version": version,
                    "size_bytes": size_bytes,
                    "release_notes_url": release_notes_url,
                },
                "staging": staged_update_package_json(&staged),
                "apply": apply,
                "explicit_consent": "the explicit /update /silent invocation authorizes this one update; it does not enable future unattended updates",
                "restart_recovery": "run `update recover` after restart and require installer-invoked `update complete` before treating the upgrade as successful",
            }))
        }
    }
}

fn run_scheduled_update_check() -> anyhow::Result<serde_json::Value> {
    let settings = wcleaner_core::settings::load_settings();
    if !settings.update_checks_enabled {
        return Ok(serde_json::json!({
            "outcome": "skipped",
            "reason": "update checks disabled in settings",
        }));
    }
    if settings.update_manifest_url.is_empty() || settings.update_signer_thumbprint.is_empty() {
        return Err(target_invalid(
            "scheduled update check requires manifest url and signer thumbprint in settings",
        ));
    }
    let text = fetch_update_manifest_text(&settings.update_manifest_url)?;
    let parsed = if wcleaner_core::update::is_signed_update_manifest(&text) {
        if settings.update_verifying_key.is_empty() || settings.update_key_id.is_empty() {
            return Err(target_invalid(
                "signed update manifest requires pinned update_verifying_key and update_key_id in settings",
            ));
        }
        wcleaner_core::update::verify_signed_update_manifest(
            &text,
            &settings.update_key_id,
            &settings.update_verifying_key,
        )
        .map_err(|error| {
            operational_trace_error(format!("signed update manifest rejected: {error}"))
        })?
    } else {
        // Scheduled checks run unattended: unsigned manifests are never
        // acceptable there because nobody is present to judge the override.
        return Err(target_invalid(
            "scheduled update check refuses unsigned update manifests",
        ));
    };
    let architecture = match std::env::consts::ARCH {
        "x86_64" => "x64",
        "aarch64" => "arm64",
        other => other,
    };
    let outcome = wcleaner_core::update::evaluate_update(
        &parsed,
        env!("CARGO_PKG_VERSION"),
        architecture,
        &settings.update_signer_thumbprint.to_ascii_lowercase(),
        wcleaner_windows::os_build_number().unwrap_or(0),
    );
    let outcome = outcome
        .map_err(|error| operational_trace_error(format!("update evaluation failed: {error}")))?;
    let cache_result = record_update_check_cache(
        &settings.update_manifest_url,
        &settings.update_signer_thumbprint,
        Some(&settings.update_key_id),
        Some(&settings.update_verifying_key),
        &outcome,
    );
    Ok(with_update_check_cache_result(
        serde_json::json!({
            "outcome": "checked",
            "result": format!("{outcome:?}"),
        }),
        cache_result,
    ))
}

fn manage_update_schedule(
    action: &str,
    manifest: Option<&str>,
    signer_thumbprint: Option<&str>,
    update_key_id: Option<&str>,
    update_verifying_key: Option<&str>,
) -> anyhow::Result<serde_json::Value> {
    let mut settings = wcleaner_core::settings::load_settings();
    match action {
        "enable" => {
            let previous_settings = settings.clone();
            let url = manifest
                .ok_or_else(|| target_invalid("schedule enable requires --manifest https url"))?;
            if !url.starts_with("https://") {
                return Err(target_invalid("scheduled update manifest must use https"));
            }
            let thumbprint = signer_thumbprint.ok_or_else(|| {
                target_invalid("schedule enable requires --signer-thumbprint (40 hex chars)")
            })?;
            let key_id = update_key_id
                .map(str::to_string)
                .filter(|value| !value.is_empty())
                .or_else(|| {
                    (!settings.update_key_id.is_empty()).then(|| settings.update_key_id.clone())
                })
                .ok_or_else(|| {
                    target_invalid(
                        "schedule enable requires --update-key-id or an existing validated update_key_id setting",
                    )
                })?;
            let verifying_key = update_verifying_key
                .map(str::to_string)
                .filter(|value| !value.is_empty())
                .or_else(|| {
                    (!settings.update_verifying_key.is_empty())
                        .then(|| settings.update_verifying_key.clone())
                })
                .ok_or_else(|| {
                    target_invalid(
                        "schedule enable requires --update-verifying-key or an existing validated update_verifying_key setting",
                    )
                })?;
            // The scheduled task runs `update run-scheduled` which reads the
            // manifest URL and signer thumbprint from validated settings, so
            // no user-controlled content ever reaches the task command line
            // beyond the resolved exe path. Resolve it before changing the
            // durable consent settings.
            let exe = std::env::current_exe().map_err(|error| {
                operational_trace_error(format!("current exe resolution failed: {error}"))
            })?;
            settings.update_manifest_url = url.to_string();
            settings.update_signer_thumbprint = thumbprint.to_ascii_lowercase();
            settings.update_key_id = key_id;
            settings.update_verifying_key = verifying_key;
            settings.update_checks_enabled = true;
            wcleaner_core::settings::save_settings(&settings).map_err(|error| {
                operational_trace_error(format!("settings save failed: {error}"))
            })?;
            let command_line = format!(
                "{} update run-scheduled",
                quote_windows_command_argument(&exe.display().to_string())
            );
            let output = std::process::Command::new("schtasks")
                .args([
                    "/create",
                    "/tn",
                    UPDATE_TASK_NAME,
                    "/sc",
                    "daily",
                    "/f",
                    "/tr",
                ])
                .arg(&command_line)
                .output()
                .map_err(|error| {
                    operational_trace_error(format!("schtasks launch failed: {error}"))
                })?;
            if !output.status.success() {
                let rollback_note = match wcleaner_core::settings::save_settings(&previous_settings)
                {
                    Ok(()) => "previous settings restored".to_string(),
                    Err(error) => format!(
                        "settings rollback failed: {error}; inspect update settings before relying on the consent state"
                    ),
                };
                let detail = {
                    let stderr = String::from_utf8_lossy(&output.stderr);
                    if stderr.trim().is_empty() {
                        String::from_utf8_lossy(&output.stdout).to_string()
                    } else {
                        stderr.to_string()
                    }
                };
                return Err(operational_trace_error(format!(
                    "schtasks create failed: {}; {rollback_note}",
                    detail.trim()
                )));
            }
            Ok(serde_json::json!({
                "outcome": "scheduled",
                "task": UPDATE_TASK_NAME,
                "manifest": url,
                "note": "daily check registered; offline use is unaffected because failures are non-fatal",
            }))
        }
        "disable" => {
            settings.update_checks_enabled = false;
            wcleaner_core::settings::save_settings(&settings).map_err(|error| {
                operational_trace_error(format!("settings save failed: {error}"))
            })?;
            let output = std::process::Command::new("schtasks")
                .args(["/delete", "/tn", UPDATE_TASK_NAME, "/f"])
                .output()
                .map_err(|error| {
                    operational_trace_error(format!("schtasks launch failed: {error}"))
                })?;
            Ok(serde_json::json!({
                "outcome": "disabled",
                "task_removed": output.status.success(),
            }))
        }
        "status" => {
            let output = std::process::Command::new("schtasks")
                .args(["/query", "/tn", UPDATE_TASK_NAME])
                .output()
                .map_err(|error| {
                    operational_trace_error(format!("schtasks launch failed: {error}"))
                })?;
            Ok(serde_json::json!({
                "outcome": "status",
                "enabled_in_settings": settings.update_checks_enabled,
                "manifest": settings.update_manifest_url,
                "task_registered": output.status.success(),
            }))
        }
        other => Err(target_invalid(format!(
            "unknown schedule action {other:?}; expected enable, disable, or status"
        ))),
    }
}

fn update_journal_path() -> std::path::PathBuf {
    // Machine-scoped by design: the install itself is per-machine, and the
    // completion contract is invoked by the MSI deferred custom action running
    // as SYSTEM. A user-profile journal would resolve to the SYSTEM profile in
    // that context and the completion would never see the real journal.
    std::env::var_os("PROGRAMDATA")
        .map(std::path::PathBuf::from)
        .unwrap_or_else(std::env::temp_dir)
        .join("WCleaner")
        .join("update-journal.json")
}

fn hex_encode(data: &[u8]) -> String {
    wcleaner_core::hex_lower(data)
}

fn hex_decode(text: &str) -> Option<Vec<u8>> {
    if !text.len().is_multiple_of(2) {
        return None;
    }
    (0..text.len())
        .step_by(2)
        .map(|index| u8::from_str_radix(&text[index..index + 2], 16).ok())
        .collect()
}

const UPDATE_JOURNAL_PROTECTION_PREFIX: &str = "WCJ2:";

fn hmac_sha256(key: &[u8], message: &[u8]) -> Vec<u8> {
    use sha2::Digest;

    const BLOCK: usize = 64;
    let mut key_block = [0u8; BLOCK];
    if key.len() > BLOCK {
        let hashed = sha2::Sha256::digest(key);
        key_block[..32].copy_from_slice(&hashed);
    } else {
        key_block[..key.len()].copy_from_slice(key);
    }
    let mut inner = sha2::Sha256::new();
    inner.update(key_block.iter().map(|byte| byte ^ 0x36).collect::<Vec<_>>());
    inner.update(message);
    let inner_hash = inner.finalize();
    let mut outer = sha2::Sha256::new();
    outer.update(key_block.iter().map(|byte| byte ^ 0x5c).collect::<Vec<_>>());
    outer.update(inner_hash);
    outer.finalize().to_vec()
}

fn update_journal_key_path() -> std::path::PathBuf {
    std::env::var_os("PROGRAMDATA")
        .map(std::path::PathBuf::from)
        .unwrap_or_else(std::env::temp_dir)
        .join("WCleaner")
        .join("update-journal.key")
}

/// Load the journal authentication key without ever creating it. Recovery
/// and completion only ever consume journal state; a missing key in those
/// paths means the state is foreign or tampered, not that trust material
/// should be casually minted — creation would let a deleted key "launder" a
/// forged journal into a freshly trusted one.
fn load_journal_key() -> Result<Vec<u8>, String> {
    let key_path = update_journal_key_path();
    if let Ok(raw) = std::fs::read_to_string(&key_path) {
        if let Some(key) = hex_decode(raw.trim())
            && key.len() == 32
        {
            return Ok(key);
        }
        return Err("update journal key file is corrupt; refusing to trust journal state".into());
    }
    Err("update journal key is absent; journal state cannot be authenticated".into())
}

/// Create a fresh journal authentication key with provenance reset. This is
/// the ONLY key-creation path, and it belongs to apply alone: any preexisting
/// key is discarded because an unprivileged local writer could have preplanted
/// both directory and key before first hardening, and a key of unknown
/// provenance authenticates nothing. Regenerating at apply is always safe —
/// apply starts a new update and writes its journal afterwards, so no
/// legitimate consumer ever depends on the previous key.
fn create_journal_key_with_provenance_reset_at(
    key_path: &std::path::Path,
) -> Result<Vec<u8>, String> {
    use std::io::Write as _;

    if let Ok(metadata) = std::fs::symlink_metadata(key_path) {
        if metadata.is_dir() {
            return Err("update journal key path is a directory".into());
        }
        // Remove the preexisting name rather than overwriting through it. A
        // preplanted symlink or hardlink must never cause the fresh secret to
        // be written into attacker-readable storage outside the protected
        // journal directory.
        std::fs::remove_file(key_path).map_err(|error| {
            format!("preexisting update journal key could not be removed: {error}")
        })?;
    }
    let key = wcleaner_windows::random_bytes(32)?;
    let mut file = std::fs::OpenOptions::new()
        .write(true)
        .create_new(true)
        .open(key_path)
        .map_err(|error| format!("update journal key creation failed: {error}"))?;
    file.write_all(hex_encode(&key).as_bytes())
        .map_err(|error| format!("update journal key write failed: {error}"))?;
    file.sync_all()
        .map_err(|error| format!("update journal key synchronization failed: {error}"))?;
    Ok(key)
}

fn create_journal_key_with_provenance_reset() -> Result<Vec<u8>, String> {
    create_journal_key_with_provenance_reset_at(&update_journal_key_path())
}

/// Write the update journal authenticated with HMAC-SHA256 keyed by the
/// machine-protected key. The journal steers rollback deletion and
/// completion, so unauthenticated machine state is not acceptable even inside
/// an ACL-restricted directory: any writer who somehow reaches the file still
/// cannot forge valid content.
fn update_journal_envelope_with_key(json: &str, key: &[u8]) -> String {
    let mac = hex_encode(&hmac_sha256(key, json.as_bytes()));
    format!("{UPDATE_JOURNAL_PROTECTION_PREFIX}{mac}\n{json}")
}

fn update_journal_envelope(json: &str) -> std::io::Result<String> {
    let key = load_journal_key()
        .map_err(|error| std::io::Error::other(format!("journal key unavailable: {error}")))?;
    Ok(update_journal_envelope_with_key(json, &key))
}

fn write_update_journal(path: &std::path::Path, json: &str) -> std::io::Result<()> {
    atomic_write_file(path, &update_journal_envelope(json)?)
}

/// Read and authenticate the update journal. Anything that is not a valid
/// HMAC-authenticated payload written by this product — plaintext JSON
/// included — is foreign or tampered state and must fail closed: recovery
/// decisions and deletion targets derive from this content.
fn read_update_journal_payload(text: &str, key: &[u8]) -> Result<String, String> {
    let Some(envelope) = text.strip_prefix(UPDATE_JOURNAL_PROTECTION_PREFIX) else {
        return Err(
            "update journal is not authenticated machine state (missing protection envelope)"
                .into(),
        );
    };
    let Some((mac_hex, payload)) = envelope.split_once('\n') else {
        return Err("update journal protection envelope is malformed".into());
    };
    let expected = hmac_sha256(key, payload.as_bytes());
    let Some(presented) = hex_decode(mac_hex.trim()) else {
        return Err("update journal authentication tag is invalid".into());
    };
    if presented.len() != expected.len()
        || !presented
            .iter()
            .zip(expected.iter())
            .fold(0u8, |acc, (a, b)| acc | (a ^ b))
            .eq(&0)
    {
        return Err("update journal authentication failed: content is forged or tampered".into());
    }
    Ok(payload.to_string())
}

fn read_update_journal(path: &std::path::Path, key: &[u8]) -> Result<String, String> {
    let text = std::fs::read_to_string(path).map_err(|error| error.to_string())?;
    read_update_journal_payload(&text, key)
}

/// Machine provenance marker proving that the current journal key was created
/// by a genuine elevated apply. The marker is not secret and carries no journal
/// authority by itself; its purpose is narrower and critical: recovery must not
/// authenticate a preplanted journal with a preplanted key merely because both
/// attacker-controlled files agree with each other. Standard users cannot bind
/// that state to the write-protected HKLM fingerprint of the genuine key.
fn update_journal_key_fingerprint(key: &[u8]) -> String {
    use sha2::Digest;
    hex_encode(&sha2::Sha256::digest(key))
}

/// Machine provenance must bind to the exact generated key, not merely prove
/// that some historical apply occurred. A stale marker alone would otherwise
/// remain useful after uninstall/reinstall or namespace deletion. The digest
/// is safe to store in readable HKLM because the key is a random 256-bit
/// secret; knowing its digest does not help fabricate it.
///
/// Load the journal key once and validate machine provenance against those
/// exact bytes. Returning the same key for journal authentication closes the
/// race where a namespace writer swaps the key after a separate provenance
/// check but before HMAC verification.
fn validated_update_journal_key() -> Result<Vec<u8>, String> {
    let key = load_journal_key()?;
    let expected = update_journal_key_fingerprint(&key);
    let actual = wcleaner_windows::read_machine_wcleaner_marker(UPDATE_JOURNAL_FINGERPRINT_MARKER)?;
    if actual.as_deref() == Some(expected.as_str()) {
        Ok(key)
    } else {
        Err("update journal key has no matching machine provenance marker; refusing preplanted or stale state".into())
    }
}

/// Report advisory write failures without changing the update outcome or
/// representing the notice as a substitute for the protected journal.
fn with_desktop_notice_warning(
    mut outcome: serde_json::Value,
    notice: Result<(), String>,
) -> serde_json::Value {
    if let Err(error) = notice {
        outcome["desktop_notice_warning"] = serde_json::json!(error);
    }
    outcome
}

/// The staged package lies in a folder of the user, where any program of theirs
/// could replace it before the installer reads it. So the copy that is checked
/// and started lies where only administrators can write.
fn protect_update_package(
    staged: &std::path::Path,
    kind: UpdatePackageKind,
    product_data: &std::path::Path,
    expected_sha256: &str,
    signer_thumbprint: &str,
) -> anyhow::Result<std::path::PathBuf> {
    let failed = |error: String| {
        operational_trace_error(format!("update package protection failed: {error}"))
    };
    let folder = product_data.join("UpdatePackage");
    fresh_protected_directory(&folder).map_err(failed)?;
    let copy = folder.join(match kind {
        UpdatePackageKind::Msi => "wcleaner-update.msi",
        UpdatePackageKind::Exe => "wcleaner-update.exe",
    });
    std::fs::copy(staged, &copy).map_err(|error| failed(error.to_string()))?;
    verify_staged_update_package(&copy, expected_sha256, signer_thumbprint)?;
    Ok(copy)
}

/// An empty folder that only administrators can write to. Its parent must be
/// protected already. Anything there before was left by an earlier update or
/// placed by somebody else, and is removed. Links are not followed.
fn fresh_protected_directory(folder: &std::path::Path) -> Result<(), String> {
    match std::fs::remove_dir_all(folder) {
        Err(error) if error.kind() != std::io::ErrorKind::NotFound => {
            return Err(format!("{}: {error}", folder.display()));
        }
        _ => {}
    }
    wcleaner_windows::ensure_protected_directory(folder)
        .map(drop)
        .map_err(|error| error.to_string())
}

fn apply_staged_update(
    staged_package: &str,
    expected_version: &str,
    expected_sha256: &str,
    confirm: bool,
    silent: bool,
    signer_thumbprint: &str,
) -> anyhow::Result<serde_json::Value> {
    if !confirm {
        return Err(target_invalid(
            "update apply replaces the running installation and requires --confirm",
        ));
    }
    if expected_sha256.len() != 64 || !expected_sha256.bytes().all(|byte| byte.is_ascii_hexdigit())
    {
        return Err(target_invalid("--expected-sha256 must be 64 hex chars"));
    }
    let path = std::path::Path::new(staged_package);
    let package_kind = verify_staged_update_package(path, expected_sha256, signer_thumbprint)?;
    let hex = expected_sha256.to_ascii_lowercase();
    // Snapshot the running installation before anything is replaced so an
    // interrupted or faulty upgrade can actually be rolled back, not merely
    // detected. Copying the running executable is permitted on Windows even
    // while it is locked for execution.
    let install_dir = std::env::current_exe()
        .ok()
        .and_then(|exe| exe.parent().map(|parent| parent.to_path_buf()));
    let journal_path = update_journal_path();
    let product_data = journal_path
        .parent()
        .ok_or_else(|| operational_trace_error("update journal has no folder"))?;
    let rollback_base = product_data.join("UpdateRollback");
    // Any user can create folders in ProgramData. The journal steers rollback
    // and completion, and the snapshot is restored over the installation, so
    // both folders are restricted to SYSTEM and administrators before anything
    // is written there. Failing to do so means neither can be trusted.
    for folder in [product_data, rollback_base.as_path()] {
        wcleaner_windows::ensure_protected_directory(folder).map_err(|error| {
            operational_trace_error(format!(
                "update journal directory protection failed: {error}",
            ))
        })?;
    }
    let rollback_root = rollback_base.join(format!("v{}", env!("CARGO_PKG_VERSION")));
    let mut snapshot_files = 0usize;
    let mut snapshot_error: Option<String> = None;
    let mut integrity_manifest_sha256 = String::new();
    let mut acl_uncaptured = 0usize;
    if let Some(dir) = &install_dir {
        if let Err(error) = fresh_protected_directory(&rollback_root) {
            snapshot_error = Some(format!("rollback directory creation failed: {error}"));
        } else {
            let mut hashes: Vec<(String, String, u32, Option<String>, u64, u64)> = Vec::new();
            // Directory fidelity: attributes, security descriptors, and
            // timestamps for every directory including the install root,
            // exactly as for files: (rel, attrs, sd_hex, modified, accessed),
            // times in epoch seconds (0 when unreadable).
            let mut snapshot_dirs: Vec<(String, u32, Option<String>, u64, u64)> = Vec::new();
            let mut reparse_records: Vec<(String, bool, String, bool)> = Vec::new();
            // The install root itself carries fidelity metadata too; its
            // manifest path is the empty relative path.
            let root_meta = std::fs::symlink_metadata(dir).ok();
            let epoch_of_root = |result: std::io::Result<std::time::SystemTime>| {
                result.ok().map(system_time_to_ticks).unwrap_or(0)
            };
            let (root_mod, root_acc) = match &root_meta {
                Some(m) => (epoch_of_root(m.modified()), epoch_of_root(m.accessed())),
                None => (0, 0),
            };
            snapshot_dirs.push((
                String::new(),
                wcleaner_windows::file_attributes_of(dir),
                wcleaner_windows::security_descriptor_bytes(dir)
                    .map(|bytes| wcleaner_core::hex_lower(&bytes)),
                root_mod,
                root_acc,
            ));
            let mut stack: Vec<(std::path::PathBuf, std::path::PathBuf)> =
                vec![(dir.clone(), rollback_root.clone())];
            while let Some((src_dir, dst_dir)) = stack.pop() {
                match std::fs::read_dir(&src_dir) {
                    Ok(entries) => {
                        for entry in entries {
                            let entry = match entry {
                                Ok(entry) => entry,
                                Err(error) => {
                                    // Fail-closed enumeration: a dropped entry
                                    // would silently omit content from both the
                                    // snapshot and the integrity manifest.
                                    snapshot_error = Some(format!(
                                        "install directory enumeration entry failed: {error}"
                                    ));
                                    break;
                                }
                            };
                            let path = entry.path();
                            // Reparse points (symlinks, junctions) are never
                            // followed or copied: following them would copy or
                            // later delete content outside the install tree.
                            let is_reparse = std::fs::symlink_metadata(&path)
                                .map(|meta| {
                                    use std::os::windows::fs::MetadataExt as _;
                                    meta.file_attributes() & 0x400 != 0
                                })
                                .unwrap_or(true);
                            if is_reparse {
                                // Reparse points are never followed, but they are
                                // product-ownable state: capture the link target so
                                // restore can recreate it exactly.
                                match wcleaner_windows::reparse_point_target(&path) {
                                    Ok((is_junction, target_text)) => {
                                        let rel = path
                                            .strip_prefix(dir)
                                            .map(|r| r.to_string_lossy().replace('\\', "/"))
                                            .unwrap_or_default();
                                        // Directory-vs-file fidelity is captured from the link itself.
                                        // FILE_ATTRIBUTE_DIRECTORY on the link
                                        // itself distinguishes directory links
                                        // regardless of target liveness; target-
                                        // following metadata misclassifies dead
                                        // directory links as file links.
                                        let target_is_dir = std::fs::symlink_metadata(&path)
                                            .map(|meta| {
                                                use std::os::windows::fs::MetadataExt as _;
                                                meta.file_attributes() & 0x10 != 0
                                            })
                                            .unwrap_or(false);
                                        reparse_records.push((
                                            rel,
                                            is_junction,
                                            target_text,
                                            target_is_dir,
                                        ));
                                    }
                                    Err(error) => {
                                        snapshot_error = Some(format!(
                                            "reparse capture of {} failed: {error}",
                                            path.display()
                                        ));
                                        break;
                                    }
                                }
                                continue;
                            }
                            let target = dst_dir.join(entry.file_name());
                            if path.is_dir() {
                                let dir_meta = std::fs::symlink_metadata(&path).ok();
                                let epoch_of = |result: std::io::Result<std::time::SystemTime>| {
                                    result.ok().map(system_time_to_ticks).unwrap_or(0)
                                };
                                let (mod_t, acc_t) = match &dir_meta {
                                    Some(m) => (epoch_of(m.modified()), epoch_of(m.accessed())),
                                    None => (0, 0),
                                };
                                snapshot_dirs.push((
                                    target
                                        .strip_prefix(&rollback_root)
                                        .map(|r| r.to_string_lossy().replace('\\', "/"))
                                        .unwrap_or_default(),
                                    wcleaner_windows::file_attributes_of(&path),
                                    wcleaner_windows::security_descriptor_bytes(&path)
                                        .map(|bytes| wcleaner_core::hex_lower(&bytes)),
                                    mod_t,
                                    acc_t,
                                ));
                                match std::fs::create_dir_all(&target) {
                                    Ok(()) => stack.push((path, target)),
                                    Err(error) => {
                                        // A directory we cannot mirror is a partial
                                        // snapshot; refuse the upgrade rather than
                                        // silently omitting its contents.
                                        snapshot_error = Some(format!(
                                            "snapshot directory creation for {} failed: {error}",
                                            target.display()
                                        ));
                                        break;
                                    }
                                }
                            } else if path.is_file() {
                                match std::fs::copy(&path, &target) {
                                    Ok(_) => {
                                        // Metadata fidelity: CopyFile-derived copies do not
                                        // carry exact timestamps; preserve them so a restore
                                        // replicates the pre-upgrade state byte-and-time exact.
                                        if let Ok(meta) = std::fs::metadata(&path) {
                                            let times = std::fs::FileTimes::new();
                                            let times = times
                                                .set_accessed(
                                                    meta.accessed()
                                                        .unwrap_or(std::time::SystemTime::now()),
                                                )
                                                .set_modified(
                                                    meta.modified()
                                                        .unwrap_or(std::time::SystemTime::now()),
                                                );
                                            let _ = std::fs::File::options()
                                                .write(true)
                                                .open(&target)
                                                .and_then(|file| file.set_times(times));
                                        }
                                        snapshot_files += 1;
                                        // Integrity record: relative path +
                                        // sha256, verified before restore so
                                        // a tampered or partial snapshot can
                                        // never be restored over the install.
                                        let hex = match wcleaner_core::sha256_file_hex(&target) {
                                            Some(hex) => hex,
                                            None => {
                                                snapshot_error = Some(format!(
                                                    "snapshot hash of {} failed",
                                                    target.display()
                                                ));
                                                break;
                                            }
                                        };
                                        {
                                            let rel = target
                                                .strip_prefix(&rollback_root)
                                                .map(|r| r.to_string_lossy().replace('\\', "/"))
                                                .unwrap_or_default();
                                            let file_attrs =
                                                wcleaner_windows::file_attributes_of(&target);
                                            let sd_hex =
                                                wcleaner_windows::security_descriptor_bytes(&path)
                                                    .map(|bytes| wcleaner_core::hex_lower(&bytes));
                                            let src_meta = std::fs::symlink_metadata(&path).ok();
                                            let nanos_of =
                                                |result: std::io::Result<std::time::SystemTime>| {
                                                    result
                                                        .ok()
                                                        .map(system_time_to_ticks)
                                                        .unwrap_or(0)
                                                };
                                            let (fmod, facc) = match &src_meta {
                                                Some(m) => {
                                                    (nanos_of(m.modified()), nanos_of(m.accessed()))
                                                }
                                                None => (0, 0),
                                            };
                                            hashes.push((rel, hex, file_attrs, sd_hex, fmod, facc));
                                        }
                                    }
                                    Err(error) => {
                                        snapshot_error = Some(format!(
                                            "snapshot copy of {} failed: {error}",
                                            path.display()
                                        ));
                                        break;
                                    }
                                }
                            }
                        }
                    }
                    Err(error) => {
                        snapshot_error = Some(format!("install directory unreadable: {error}"));
                    }
                }
                if snapshot_error.is_some() {
                    break;
                }
            }
            if snapshot_error.is_none() {
                let mut manifest: Vec<serde_json::Value> = hashes
                    .iter()
                    .map(|(rel, hex, attrs, sd, fmod, facc)| {
                        let mut entry = serde_json::json!({
                            "path": rel,
                            "sha256": hex,
                            "attributes": attrs,
                            "modified_ticks": fmod,
                            "accessed_ticks": facc,
                        });
                        if let Some(sd_hex) = sd {
                            entry["security_descriptor"] = serde_json::json!(sd_hex);
                        }
                        entry
                    })
                    .collect();
                for (rel_dir, attrs, sd, mod_t, acc_t) in &snapshot_dirs {
                    let mut entry = serde_json::json!({
                        "path": rel_dir,
                        "dir": true,
                        "attributes": attrs,
                        "modified_ticks": mod_t,
                        "accessed_ticks": acc_t,
                    });
                    if let Some(sd_hex) = sd {
                        entry["security_descriptor"] = serde_json::json!(sd_hex);
                    }
                    manifest.push(entry);
                }
                for (rel, is_junction, target_text, target_is_dir) in &reparse_records {
                    manifest.push(serde_json::json!({
                        "path": rel,
                        "reparse": if *is_junction { "junction" } else { "symlink" },
                        "target": target_text,
                        "target_is_dir": target_is_dir,
                    }));
                }
                // Honest ACL degradation: count files whose security descriptor
                // could not be captured. The snapshot is still restorable, but
                // the operator must know ACL fidelity is partial rather than exact.
                acl_uncaptured = hashes
                    .iter()
                    .filter(|(_, _, _, sd, _, _)| sd.is_none())
                    .count()
                    + snapshot_dirs
                        .iter()
                        .filter(|(_, _, sd, _, _)| sd.is_none())
                        .count();
                let manifest_bytes = serde_json::to_string_pretty(&manifest).unwrap_or_default();
                {
                    use sha2::Digest as _;
                    let digest = sha2::Sha256::digest(manifest_bytes.as_bytes());
                    integrity_manifest_sha256 = wcleaner_core::hex_lower(&digest);
                }
                if let Err(error) = std::fs::write(
                    rollback_root.join("snapshot-integrity.json"),
                    manifest_bytes,
                ) {
                    snapshot_error = Some(format!("integrity manifest write failed: {error}"));
                }
            }
        }
    }
    // Refuse to proceed without a usable rollback snapshot: upgrading without
    // recovery violates the repository safety contract.
    if let Some(error) = snapshot_error {
        return Err(operational_trace_error(format!(
            "refusing to apply update without rollback snapshot: {error}"
        )));
    }
    if install_dir.is_none() || snapshot_files == 0 {
        return Err(operational_trace_error(
            "refusing to apply update: no installation files available for rollback snapshot",
        ));
    }
    let journal = serde_json::json!({
        "state": "apply_started",
        "version": expected_version,
        "sha256": hex,
        "staged_package": staged_package,
        "previous_version": env!("CARGO_PKG_VERSION"),
        "rollback_snapshot": rollback_root.display().to_string(),
        "rollback_snapshot_files": snapshot_files,
        "rollback_acl_uncaptured": acl_uncaptured,
        "integrity_manifest_sha256": integrity_manifest_sha256,
        "install_dir": install_dir.map(|d| d.display().to_string()),
        "started_epoch_seconds": std::time::SystemTime::now()
            .duration_since(std::time::UNIX_EPOCH)
            .map(|d| d.as_secs())
            .unwrap_or(0),
    });
    let launch_package = protect_update_package(
        path,
        package_kind,
        product_data,
        expected_sha256,
        signer_thumbprint,
    )?;
    let apply_key = create_journal_key_with_provenance_reset().map_err(|error| {
        operational_trace_error(format!("update journal key creation failed: {error}"))
    })?;
    let apply_envelope =
        update_journal_envelope_with_key(&serde_json::to_string_pretty(&journal)?, &apply_key);
    atomic_write_file(&journal_path, &apply_envelope).map_err(|error| {
        operational_trace_error(format!("update journal write failed: {error}"))
    })?;
    // Record machine-scope provenance only after the protected namespace and
    // authenticated journal exist, but before any installer mutation starts.
    // Without this marker, recovery/completion must reject first-use file
    // state as potentially preplanted even if the attacker knows the key they
    // planted there themselves.
    let generation = update_journal_key_fingerprint(&apply_key);
    wcleaner_windows::write_machine_wcleaner_marker(UPDATE_JOURNAL_FINGERPRINT_MARKER, &generation)
        .map_err(|error| {
            operational_trace_error(format!(
                "update journal machine provenance marker write failed: {error}"
            ))
        })?;
    let notice = wcleaner_windows::write_update_recovery_notice(
        &generation,
        Some(UpdateRecoveryNotice::ApplyStarted),
    );
    // Launch detached so the installer can replace this running binary; the
    // process must not be a child that dies with us.
    let mut command = if package_kind == UpdatePackageKind::Msi {
        let mut c =
            std::process::Command::new(wcleaner_windows::windows_installer_executable_path());
        c.arg("/i").arg(&launch_package);
        if silent {
            c.arg("/qn").arg("/norestart");
        }
        c
    } else {
        let mut c = std::process::Command::new(&launch_package);
        if silent {
            c.arg("/S");
        }
        c
    };
    command.spawn().map_err(|error| {
        operational_trace_error(format!("update installer launch failed: {error}"))
    })?;
    Ok(with_desktop_notice_warning(
        serde_json::json!({
            "outcome": "apply_launched",
            "version": expected_version,
            "silent": silent,
            "journal": journal_path.display().to_string(),
            "note": "installer launched detached; restart may be required; run `update recover` after restart to confirm completion",
        }),
        notice,
    ))
}

fn atomic_write_file(path: &std::path::Path, contents: &str) -> std::io::Result<()> {
    // Crash-safe replacement: write the complete payload to a same-directory
    // temporary file, then rename over the target. A power loss mid-write can
    // then only ever leave the old valid file or the new valid file, never a
    // truncated journal that reads as corrupted state.
    let tmp = path.with_file_name(format!(
        ".{}.tmp-{}",
        path.file_name()
            .map(|n| n.to_string_lossy().into_owned())
            .unwrap_or_else(|| "journal".into()),
        std::process::id()
    ));
    // Power-loss durability: the payload must reach stable storage before
    // the rename, not merely the OS cache. sync_all is the fsync equivalent;
    // without it a crash after rename can expose a zero-length journal.
    {
        // FILE_FLAG_WRITE_THROUGH (0x80000000) keeps intermediate writes out
        // of the volatile cache so even a crash between write and sync
        // cannot expose partially flushed content.
        use std::os::windows::fs::OpenOptionsExt as _;
        let mut file = std::fs::OpenOptions::new()
            .write(true)
            .create(true)
            .truncate(true)
            .custom_flags(0x80000000)
            .open(&tmp)?;
        use std::io::Write as _;
        file.write_all(contents.as_bytes())?;
        file.sync_all()?;
    }
    std::fs::rename(&tmp, path)?;
    // The rename itself is only durable once the parent directory metadata
    // is flushed; without this a power loss after rename can un-happen the
    // replacement on copy-on-write or journaling edge cases.
    if let Some(parent) = path.parent() {
        use std::os::windows::fs::OpenOptionsExt as _;
        // Fail-closed: the replacement is only proven durable once the
        // directory entry itself is flushed. Best-effort here would silently
        // reintroduce the power-loss window this function exists to close.
        // FlushFileBuffers requires write access on the directory handle;
        // a read handle opens but the flush fails with access denied.
        let dir = std::fs::OpenOptions::new()
            .write(true)
            .custom_flags(0x02000000)
            .open(parent)?;
        dir.sync_all()?;
    }
    Ok(())
}

// Windows stores file times as FILETIME: unsigned 100-nanosecond ticks
// since 1601-01-01. Encoding manifest times as raw ticks covers the entire
// filesystem-representable range, unlike nanoseconds-since-1970 which
// cannot represent pre-1970 timestamps at all.
const FILETIME_UNIX_OFFSET_TICKS: u128 = 116_444_736_000_000_000;

fn system_time_to_ticks(time: std::time::SystemTime) -> u64 {
    let ticks = match time.duration_since(std::time::UNIX_EPOCH) {
        Ok(d) => FILETIME_UNIX_OFFSET_TICKS.saturating_add(d.as_nanos() / 100),
        Err(e) => FILETIME_UNIX_OFFSET_TICKS.saturating_sub(e.duration().as_nanos() / 100),
    };
    ticks.min(u64::MAX as u128) as u64
}

/// Applies manifest-carrying file timestamps exactly.
///
/// Returns Ok(true) when times were applied (or no times exist in the
/// manifest), Ok(false) when the metadata itself is type-malformed — a
/// degraded condition the caller must count and surface rather than treat
/// as success or absence. Operational failures remain hard errors.
fn apply_file_times_from_entry(
    entry: Option<&serde_json::Value>,
    target: &std::path::Path,
) -> anyhow::Result<bool> {
    // File timestamp fidelity comes from the integrity manifest (nanosecond
    // precision captured at snapshot time), never from the snapshot copy's own
    // metadata, which copy semantics may have perturbed. Missing keys mean the
    // snapshot predates file-time fidelity and are skipped. Application is
    // fail-closed: a file whose times cannot be restored is not exact.
    let Some(entry) = entry else {
        return Ok(true);
    };
    // Type validation: a present key with a non-u64 value (string, negative,
    // float) is malformed snapshot metadata, not absence — the caller counts
    // it rather than silently skipping restoration.
    let mut malformed = false;
    let typed = |key: &str, malformed: &mut bool| -> Option<u64> {
        match entry.get(key) {
            None => None,
            Some(value) => match value.as_u64() {
                Some(v) => Some(v),
                None => {
                    *malformed = true;
                    None
                }
            },
        }
    };
    let mod_ns = typed("modified_ticks", &mut malformed).unwrap_or(0);
    let acc_ns = typed("accessed_ticks", &mut malformed).unwrap_or(0);
    if malformed {
        return Ok(false);
    }
    if mod_ns == 0 && acc_ns == 0 {
        return Ok(true);
    }
    // Direct FILETIME application: the full tick range is valid filesystem
    // state (year-3000 restores exactly rather than degrading), and there is
    // no SystemTime conversion window to lose. Only non-u64 metadata types
    // count as malformed; representable-but-wrong values are exact restoration
    // or a verification mismatch elsewhere, never malformed metadata.
    wcleaner_windows::set_file_times_filetime(&target.to_string_lossy(), mod_ns, acc_ns)
        .map_err(operational_trace_error)?;
    Ok(true)
}

fn decode_security_descriptor_hex(sd_hex: &str) -> Option<Vec<u8>> {
    // One decoder for every restore path: odd length or non-hex content is
    // malformed snapshot metadata, never a panic and never a silent skip.
    if !sd_hex.len().is_multiple_of(2) || !sd_hex.bytes().all(|byte| byte.is_ascii_hexdigit()) {
        return None;
    }
    (0..sd_hex.len())
        .step_by(2)
        .map(|i| u8::from_str_radix(&sd_hex[i..i + 2], 16).ok())
        .collect()
}

fn recover_update_journal(restore: bool, confirm: bool) -> anyhow::Result<serde_json::Value> {
    let journal_path = update_journal_path();
    if !journal_path.exists() {
        return Ok(serde_json::json!({
            "outcome": "no_pending_update",
            "note": "no update journal present; no interrupted upgrade to recover",
        }));
    }
    let journal_key = validated_update_journal_key()
        .map_err(|error| operational_trace_error(format!("update journal refused: {error}")))?;
    let text = read_update_journal(&journal_path, &journal_key)
        .map_err(|error| operational_trace_error(format!("update journal refused: {error}")))?;
    let journal: serde_json::Value = serde_json::from_str(&text)
        .map_err(|error| operational_trace_error(format!("update journal corrupt: {error}")))?;
    // Concurrent recovery executions must never interleave: two processes
    // copying the same snapshot and deleting the same journal race on every
    // mutation. Because update recovery mutates machine-wide installation
    // state, the mutex is global across sessions rather than per-user. A
    // kernel-owned named mutex admits exactly one recovery:
    // ownership is atomic at creation, and the kernel releases the mutex when
    // the holder process dies for any reason — there is no stale state to
    // reclaim, no pid file to race, and no window where a contender can
    // misread ownership.
    let _recovery_mutex =
        match wcleaner_windows::RecoveryMutex::try_acquire("Global\\WCleanerUpdateRecovery") {
            Ok(Some(mutex)) => mutex,
            Ok(None) => {
                return Err(operational_trace_error(
                    "another update recovery is already in progress; retry after it completes",
                ));
            }
            Err(error) => {
                return Err(operational_trace_error(format!(
                    "recovery mutex acquisition failed: {error}",
                )));
            }
        };
    let target_version = journal
        .get("version")
        .and_then(|v| v.as_str())
        .unwrap_or("")
        .to_string();
    let current = env!("CARGO_PKG_VERSION");
    if current == target_version {
        // Version equality is NOT proof of completion: an installer interrupted
        // after replacing the executable but before later payload files leaves
        // the version string matching while the install is incomplete. Only an
        // explicit completion marker written by the installer at the very end
        // of a successful upgrade may clear the journal; anything else falls
        // through to restore.
        let completed = journal
            .get("state")
            .and_then(|v| v.as_str())
            .map(|state| state == "upgrade_completed")
            .unwrap_or(false);
        if completed {
            std::fs::remove_file(&journal_path).map_err(|error| {
                operational_trace_error(format!(
                    "completed-update journal deletion failed for {}: {error}",
                    journal_path.display()
                ))
            })?;
            let notice = wcleaner_windows::write_update_recovery_notice(
                &update_journal_key_fingerprint(&journal_key),
                None,
            );
            return Ok(with_desktop_notice_warning(
                serde_json::json!({
                    "outcome": "upgrade_completed",
                    "version": target_version,
                    "note": "installer-recorded completion marker present; journal cleared",
                }),
                notice,
            ));
        }
        // Fall through: version match without a completion marker is an
        // interrupted upgrade and must be restorable.
    }
    if restore {
        if !confirm {
            return Err(target_invalid(
                "restoring the pre-upgrade installation requires --confirm",
            ));
        }
        let snapshot = journal
            .get("rollback_snapshot")
            .and_then(|v| v.as_str())
            .ok_or_else(|| {
                operational_trace_error("journal carries no rollback snapshot; cannot restore")
            })?;
        let install_dir = std::env::current_exe()
            .ok()
            .and_then(|exe| exe.parent().map(|parent| parent.to_path_buf()))
            .ok_or_else(|| operational_trace_error("cannot resolve installation directory"))?;
        // Verify snapshot integrity before restoring anything: a tampered or
        // partial snapshot must never overwrite the installation.
        let integrity_path = std::path::Path::new(snapshot).join("snapshot-integrity.json");
        let integrity_bytes = std::fs::read(&integrity_path).map_err(|error| {
            operational_trace_error(format!("snapshot integrity manifest unreadable: {error}"))
        })?;
        // The manifest hash was recorded in the journal at apply time; the two
        // live in different stores, so tampering or truncation of either is
        // detected rather than trusted.
        let expected_manifest = journal
            .get("integrity_manifest_sha256")
            .and_then(|v| v.as_str())
            .unwrap_or("");
        if expected_manifest.is_empty() {
            return Err(operational_trace_error(
                "journal carries no integrity manifest hash; refusing to restore an unverifiable snapshot",
            ));
        }
        {
            use sha2::Digest as _;
            let digest = sha2::Sha256::digest(&integrity_bytes);
            let actual_manifest = wcleaner_core::hex_lower(&digest);
            if actual_manifest != expected_manifest {
                return Err(operational_trace_error(
                    "integrity manifest does not match the journal record; refusing to restore",
                ));
            }
        }
        let integrity_text = String::from_utf8_lossy(&integrity_bytes).to_string();
        let integrity: Vec<serde_json::Value> =
            serde_json::from_str(&integrity_text).map_err(|error| {
                operational_trace_error(format!("integrity manifest corrupt: {error}"))
            })?;
        let integrity_index: std::collections::HashMap<&str, &serde_json::Value> = integrity
            .iter()
            .filter_map(|entry| {
                entry
                    .get("path")
                    .and_then(|v| v.as_str())
                    .map(|rel| (rel, entry))
            })
            .collect();
        for entry in &integrity {
            let rel = entry.get("path").and_then(|v| v.as_str()).unwrap_or("");
            let is_dir_entry = entry.get("dir").and_then(|v| v.as_bool()).unwrap_or(false);
            // The empty relative path is valid exclusively for directory
            // entries: it denotes the install root itself. Every other entry
            // must carry a real root-relative path.
            if (rel.is_empty() && !is_dir_entry)
                || rel.contains("..")
                || rel.starts_with('/')
                || rel.starts_with('\\')
                || rel.contains(':')
            {
                return Err(operational_trace_error(
                    "integrity manifest carries an unsafe relative path",
                ));
            }
            if entry.get("dir").and_then(|v| v.as_bool()).unwrap_or(false)
                || entry.get("reparse").and_then(|v| v.as_str()).is_some()
            {
                continue;
            }
            let expected = entry.get("sha256").and_then(|v| v.as_str()).unwrap_or("");
            let file_path = std::path::Path::new(snapshot).join(rel.replace('/', "\\"));
            let hex = wcleaner_core::sha256_file_hex(&file_path).ok_or_else(|| {
                operational_trace_error(format!("snapshot file {rel} unreadable"))
            })?;
            if hex != expected {
                return Err(operational_trace_error(format!(
                    "snapshot file {rel} fails integrity verification; refusing to restore a tampered snapshot"
                )));
            }
        }
        let mut restored = 0usize;
        let mut removed_new = 0usize;
        let mut boot_scheduled: Vec<String> = Vec::new();
        let mut boot_deletions_scheduled: Vec<String> = Vec::new();
        let mut boot_schedule_failures: Vec<String> = Vec::new();
        // Deferred entries are typed: replacement entries complete when the
        // target matches the snapshot bytes; deletion entries complete when the
        // target is absent (link-aware: symlink_metadata, never target-following).
        // Legacy flat strings are replacement entries.
        let mut deferred: Vec<(String, String)> = journal
            .get("deferred_locked_files")
            .and_then(|v| v.as_array())
            .map(|arr| {
                arr.iter()
                    .filter_map(|v| {
                        if let Some(path) = v.as_str() {
                            Some((path.to_string(), "replace".to_string()))
                        } else {
                            let path = v.get("path").and_then(|p| p.as_str())?;
                            let kind = v.get("kind").and_then(|k| k.as_str()).unwrap_or("replace");
                            Some((path.to_string(), kind.to_string()))
                        }
                    })
                    .collect()
            })
            .unwrap_or_default();
        let mut restore_acl_failures = 0usize;
        let mut restore_time_malformed = 0usize;
        let mut restore_time_mismatch = 0usize;
        let snapshot_root = std::path::PathBuf::from(snapshot);
        deferred.retain(|(target, kind)| {
            if kind == "delete" {
                return std::fs::symlink_metadata(std::path::Path::new(target)).is_ok();
            }
            let target_path = std::path::Path::new(target);
            let rel = target_path
                .strip_prefix(&install_dir)
                .map(|r| r.to_string_lossy().replace('\\', "/"))
                .unwrap_or_default();
            let snap_file = snapshot_root.join(rel.replace("/", "\\"));
            !files_byte_equal(target_path, &snap_file)
        });
        let mut stack: Vec<(std::path::PathBuf, std::path::PathBuf)> =
            vec![(snapshot_root.clone(), install_dir.clone())];
        while let Some((src_dir, dst_dir)) = stack.pop() {
            let entries = std::fs::read_dir(&src_dir).map_err(|error| {
                operational_trace_error(format!("rollback snapshot unreadable: {error}"))
            })?;
            for entry in entries {
                let entry = entry.map_err(|error| {
                    operational_trace_error(format!("restore traversal entry failed: {error}"))
                })?;
                let path = entry.path();
                // Only the root-level manifest is metadata; a product file
                // legitimately named snapshot-integrity.json inside a nested
                // directory must round-trip like any other file.
                if src_dir == snapshot_root
                    && path
                        .file_name()
                        .map(|n| n == "snapshot-integrity.json")
                        .unwrap_or(false)
                {
                    continue;
                }
                // Never follow reparse points in the snapshot either.
                let is_reparse = std::fs::symlink_metadata(&path)
                    .map(|meta| {
                        use std::os::windows::fs::MetadataExt as _;
                        meta.file_attributes() & 0x400 != 0
                    })
                    .unwrap_or(true);
                if is_reparse {
                    continue;
                }
                let target = dst_dir.join(entry.file_name());
                // Ancestor-link neutralization must run before ANY use of the
                // target path - directory creation included - because
                // create_dir_all through a planted link silently succeeds while
                // everything below writes into the victim. After neutralizing,
                // the parent chain is recreated so copies never hit error 3.
                {
                    let mut ancestor = target.parent();
                    while let Some(dir) = ancestor {
                        if dir == install_dir.as_path() || !dir.starts_with(&install_dir) {
                            break;
                        }
                        let is_link = std::fs::symlink_metadata(dir)
                            .map(|meta| {
                                use std::os::windows::fs::MetadataExt as _;
                                meta.file_attributes() & 0x400 != 0
                            })
                            .unwrap_or(false);
                        if is_link {
                            std::fs::remove_dir(dir)
                                .or_else(|_| std::fs::remove_file(dir))
                                .map_err(|error| {
                                    operational_trace_error(format!(
                                        "introduced ancestor link at {} could not be removed before restore: {error}",
                                        dir.display()
                                    ))
                                })?;
                        }
                        ancestor = dir.parent();
                    }
                }
                if path.is_dir() {
                    std::fs::create_dir_all(&target).map_err(|error| {
                        operational_trace_error(format!(
                            "restore directory creation for {} failed: {error}",
                            target.display()
                        ))
                    })?;
                    stack.push((path, target));
                } else if path.is_file() {
                    // Byte-exactness is the goal, not copying for its own sake:
                    // if the target already matches the snapshot bytes (for
                    // example a boot-time replacement already landed), skip the
                    // copy entirely. Without this, the locked running image
                    // would re-fail its copy on every recovery and the deferred
                    // entry could never clear even after a successful boot.
                    // The neutralized ancestor chain must exist before copying:
                    // recreate it now that no link can be traversed.
                    if let Some(parent) = target.parent() {
                        std::fs::create_dir_all(parent).map_err(|error| {
                            operational_trace_error(format!(
                                "restore parent recreation for {} failed: {error}",
                                parent.display()
                            ))
                        })?;
                    }
                    // Never write through a link: if the target path has been
                    // replaced by a post-snapshot symlink or junction, copying
                    // would follow it and overwrite an outside victim. The link
                    // is introduced state; remove the link object itself first.
                    let target_is_reparse = std::fs::symlink_metadata(&target)
                        .map(|meta| {
                            use std::os::windows::fs::MetadataExt as _;
                            meta.file_attributes() & 0x400 != 0
                        })
                        .unwrap_or(false);
                    if target_is_reparse {
                        std::fs::remove_dir(&target)
                            .or_else(|_| std::fs::remove_file(&target))
                            .map_err(|error| {
                                operational_trace_error(format!(
                                    "introduced link at {} could not be removed before restore: {error}",
                                    target.display()
                                ))
                            })?;
                    }
                    let already_exact = files_byte_equal(&path, &target);
                    if already_exact {
                        // Identical bytes do not imply identical metadata:
                        // timestamps, attributes, and descriptors must round-trip.
                        let rel_text = path
                            .strip_prefix(&snapshot_root)
                            .map(|r| r.to_string_lossy().replace('\\', "/"))
                            .unwrap_or_default();
                        let manifest_entry = integrity_index.get(rel_text.as_str()).copied();
                        // A file whose bytes match but whose times cannot be
                        // written (classically the locked running image) is not
                        // exact: fall through to the copy path, which either
                        // rewrites and retries or defers to boot replacement.
                        // The running process image cannot be opened for any
                        // write-class access while executing, so its timestamps
                        // can never be restored in-place. Falling through to the
                        // copy path would defer forever for a byte-identical file.
                        // Byte-exactness is the strongest achievable guarantee for
                        // the running image; every other file is fully exact.
                        let is_running_image = std::env::current_exe()
                            .ok()
                            .map(|exe| exe == target)
                            .unwrap_or(false);
                        let times_exact = if is_running_image {
                            // FILE_WRITE_ATTRIBUTES is metadata-class access,
                            // not content write — Windows usually grants it on
                            // the running image, so attempt exact restoration
                            // first. Only if the open/apply genuinely fails do
                            // we fall back to verification: metadata type
                            // corruption counts as malformed, while valid
                            // manifest values whose live times cannot be
                            // corrected count as a fidelity MISMATCH — a
                            // distinct diagnostic class, never conflated.
                            match apply_file_times_from_entry(manifest_entry, &target) {
                                Ok(true) => true,
                                Ok(false) => {
                                    restore_time_malformed += 1;
                                    true
                                }
                                Err(_) => {
                                    let live_ticks =
                                        std::fs::symlink_metadata(&target).ok().map(|meta| {
                                            (
                                                meta.modified()
                                                    .ok()
                                                    .map(system_time_to_ticks)
                                                    .unwrap_or(0),
                                                meta.accessed()
                                                    .ok()
                                                    .map(system_time_to_ticks)
                                                    .unwrap_or(0),
                                            )
                                        });
                                    if let (Some(entry), Some((live_mod, live_acc))) =
                                        (manifest_entry, live_ticks)
                                    {
                                        let want_mod = entry
                                            .get("modified_ticks")
                                            .and_then(|v| v.as_u64())
                                            .unwrap_or(0);
                                        let want_acc = entry
                                            .get("accessed_ticks")
                                            .and_then(|v| v.as_u64())
                                            .unwrap_or(0);
                                        if want_mod > 0 && live_mod != want_mod
                                            || want_acc > 0 && live_acc != want_acc
                                        {
                                            restore_time_mismatch += 1;
                                        }
                                    }
                                    true
                                }
                            }
                        } else {
                            apply_file_times_from_entry(manifest_entry, &target).unwrap_or(false)
                        };
                        if times_exact {
                            if let Some(attrs) = manifest_entry
                                .and_then(|entry| entry.get("attributes"))
                                .and_then(|v| v.as_u64())
                            {
                                wcleaner_windows::set_file_attributes(&target, attrs as u32)
                                    .map_err(|error| {
                                        operational_trace_error(format!(
                                            "attribute restore for {} failed: {error}",
                                            target.display()
                                        ))
                                    })?;
                            }
                            // ACL fidelity applies on the skip path too: identical
                            // bytes say nothing about the security descriptor.
                            if let Some(sd_hex) = manifest_entry
                                .and_then(|entry| entry.get("security_descriptor"))
                                .and_then(|v| v.as_str())
                            {
                                match decode_security_descriptor_hex(sd_hex) {
                                    Some(sd_bytes) => {
                                        wcleaner_windows::apply_security_descriptor_bytes(
                                        &target, &sd_bytes,
                                    )
                                    .map_err(|error| {
                                        operational_trace_error(format!(
                                            "security descriptor restore for {} failed: {error}",
                                            target.display()
                                        ))
                                    })?;
                                    }
                                    // Malformed snapshot metadata degrades fidelity;
                                    // it must surface exactly like an uncapturable ACL.
                                    None => restore_acl_failures += 1,
                                }
                            }
                            restored += 1;
                            deferred.retain(|(d, _)| d != &target.display().to_string());
                            continue;
                        }
                    }
                    match std::fs::copy(&path, &target) {
                        Ok(_) => {
                            // Attribute fidelity: reinstate read-only/hidden/system
                            // flags recorded in the manifest; copy resets them.
                            let rel_text = path
                                .strip_prefix(&snapshot_root)
                                .map(|r| r.to_string_lossy().replace('\\', "/"))
                                .unwrap_or_default();
                            let manifest_entry = integrity_index.get(rel_text.as_str()).copied();
                            if !apply_file_times_from_entry(manifest_entry, &target)? {
                                restore_time_malformed += 1;
                            }
                            if let Some(attrs) = manifest_entry
                                .and_then(|entry| entry.get("attributes"))
                                .and_then(|v| v.as_u64())
                            {
                                wcleaner_windows::set_file_attributes(&target, attrs as u32)
                                    .map_err(|error| {
                                        operational_trace_error(format!(
                                            "attribute restore for {} failed: {error}",
                                            target.display()
                                        ))
                                    })?;
                            }
                            // ACL fidelity: apply the captured raw security descriptor
                            // after attributes, since descriptor application can reset them.
                            if let Some(sd_hex) = manifest_entry
                                .and_then(|entry| entry.get("security_descriptor"))
                                .and_then(|v| v.as_str())
                            {
                                match decode_security_descriptor_hex(sd_hex) {
                                    Some(sd_bytes) => {
                                        wcleaner_windows::apply_security_descriptor_bytes(
                                            &target, &sd_bytes,
                                        )
                                        .map_err(|error| {
                                            operational_trace_error(format!(
                                                "security descriptor restore for {} failed: {error}",
                                                target.display()
                                            ))
                                        })?;
                                    }
                                    None => restore_acl_failures += 1,
                                }
                            }
                            restored += 1;
                            deferred.retain(|(d, _)| d != &target.display().to_string());
                        }
                        Err(error) => {
                            let is_running_image = std::env::current_exe()
                                .ok()
                                .map(|exe| exe == target)
                                .unwrap_or(false);
                            if is_running_image {
                                if !deferred
                                    .iter()
                                    .any(|(d, _)| d == &target.display().to_string())
                                {
                                    deferred.push((
                                        target.display().to_string(),
                                        "replace".to_string(),
                                    ));
                                }
                                // The canonical completion mechanism for a
                                // locked running image: schedule the
                                // replacement at boot, before any process can
                                // lock it again.
                                // MoveFileEx moves rather than copies: scheduling
                                // the replacement directly from the snapshot would
                                // consume the snapshot file at boot and leave the
                                // integrity-verified snapshot incomplete. Stage a
                                // dedicated boot copy inside the rollback root and
                                // schedule the move from there instead.
                                // Boot staging is recovery metadata, never snapshot
                                // content: it lives beside the snapshot root, not
                                // inside it, so restore traversal never copies or
                                // removes it as install state.
                                let boot_stage = std::path::Path::new(snapshot)
                                    .parent()
                                    .map(|root| root.join("boot-staging"))
                                    .unwrap_or_else(|| std::path::PathBuf::from("boot-staging"))
                                    .join(path.file_name().unwrap_or_default());
                                let staged = (|| -> Result<std::path::PathBuf, String> {
                                    let parent = boot_stage.parent().ok_or("no parent")?;
                                    std::fs::create_dir_all(parent).map_err(|error| {
                                        format!("boot staging directory failed: {error}")
                                    })?;
                                    std::fs::copy(&path, &boot_stage).map_err(|error| {
                                        format!("boot staging copy failed: {error}")
                                    })?;
                                    // Boot replacement is the completion mechanism for
                                    // locked files, so the staged copy must carry exact
                                    // manifest times; otherwise post-boot verification
                                    // would re-defer forever.
                                    let rel = path
                                        .strip_prefix(&snapshot_root)
                                        .map(|r| r.to_string_lossy().replace('\\', "/"))
                                        .unwrap_or_default();
                                    // Byte content is what the boot replacement must
                                    // guarantee; malformed time metadata degrades but
                                    // must not block the deferral itself.
                                    let boot_manifest_entry =
                                        integrity_index.get(rel.as_str()).copied();
                                    let _ = apply_file_times_from_entry(
                                        boot_manifest_entry,
                                        &boot_stage,
                                    )
                                    .map_err(|error| {
                                        format!("boot staging timestamp failed: {error}")
                                    })?;
                                    Ok(boot_stage.clone())
                                })();
                                match staged.and_then(|source| {
                                    wcleaner_windows::schedule_boot_file_replace(&source, &target)
                                }) {
                                    Ok(()) => {
                                        boot_scheduled.push(target.display().to_string());
                                    }
                                    Err(schedule_error) => {
                                        boot_schedule_failures.push(format!(
                                            "{}: {schedule_error}",
                                            target.display()
                                        ));
                                    }
                                }
                            } else {
                                return Err(operational_trace_error(format!(
                                    "restore of {} failed after {restored} files: {error}",
                                    target.display()
                                )));
                            }
                        }
                    }
                }
            }
        }
        // Restore captured reparse points before the introduced-state scan:
        // a junction the original install carried is product state, never
        // introduced clutter.
        let mut reparse_restored = 0usize;
        for entry in &integrity {
            let rel = entry.get("path").and_then(|v| v.as_str()).unwrap_or("");
            let reparse_kind = entry.get("reparse").and_then(|v| v.as_str());
            if !matches!(reparse_kind, Some("junction") | Some("symlink")) {
                continue;
            }
            let target_text = entry.get("target").and_then(|v| v.as_str()).unwrap_or("");
            if rel.is_empty() || target_text.is_empty() {
                continue;
            }
            let link = install_dir.join(rel.replace("/", "\\"));
            // Link-aware existence: a broken junction still exists as a link
            // even when its target does not. exists()/is_dir() follow the
            // target and report wrong answers for exactly those cases.
            let link_present = std::fs::symlink_metadata(&link).is_ok();
            let needs_create = if link_present {
                match wcleaner_windows::reparse_point_target(&link) {
                    Ok((_, existing)) => existing != target_text,
                    Err(_) => true,
                }
            } else {
                true
            };
            if needs_create {
                if link_present {
                    // remove_dir on a reparse link removes only the link;
                    // contents are never traversed. Failure is fail-closed:
                    // a half-restored link must never pass silently.
                    // remove_dir alone cannot remove file symlinks; try both,
                    // exactly as introduced-link removal does.
                    let removal =
                        std::fs::remove_dir(&link).or_else(|_| std::fs::remove_file(&link));
                    if let Err(error) = removal {
                        return Err(operational_trace_error(format!(
                            "reparse link removal for {} failed: {error}",
                            link.display()
                        )));
                    }
                }
                let is_junction = reparse_kind == Some("junction");
                let target_is_dir = entry
                    .get("target_is_dir")
                    .and_then(|v| v.as_bool())
                    .unwrap_or(true);
                wcleaner_windows::create_reparse_link(
                    &link,
                    target_text,
                    is_junction,
                    target_is_dir,
                )
                .map_err(|error| {
                    operational_trace_error(format!(
                        "reparse link creation for {} failed: {error}",
                        link.display()
                    ))
                })?;
                // Post-create verification: the link must resolve to exactly
                // the captured target before restore may report success.
                match wcleaner_windows::reparse_point_target(&link) {
                    Ok((_, verified)) if verified == target_text => {
                        // Target text alone is insufficient: the link type must
                        // also match, because file and directory links are
                        // different objects with different semantics.
                        let verified_is_dir = std::fs::symlink_metadata(&link)
                            .map(|meta| {
                                use std::os::windows::fs::MetadataExt as _;
                                meta.file_attributes() & 0x10 != 0
                            })
                            .unwrap_or(false);
                        if verified_is_dir == target_is_dir {
                            reparse_restored += 1;
                        } else {
                            return Err(operational_trace_error(format!(
                                "reparse link type verification for {} failed: directory={verified_is_dir}, expected {target_is_dir}",
                                link.display()
                            )));
                        }
                    }
                    other => {
                        return Err(operational_trace_error(format!(
                            "reparse link verification for {} failed: {other:?}",
                            link.display()
                        )));
                    }
                }
            }
        }
        // Remove files the interrupted install introduced: anything in the
        // install tree that the snapshot does not carry is post-snapshot
        // state, never operator data (the install directory is product-owned).
        let mut snap_files: std::collections::BTreeSet<String> = integrity
            .iter()
            .filter(|e| !e.get("dir").and_then(|v| v.as_bool()).unwrap_or(false))
            .filter_map(|e| e.get("path").and_then(|v| v.as_str()).map(str::to_string))
            .collect();
        let snap_reparse: std::collections::BTreeSet<String> = integrity
            .iter()
            .filter(|e| e.get("reparse").and_then(|v| v.as_str()).is_some())
            .filter_map(|e| e.get("path").and_then(|v| v.as_str()).map(str::to_string))
            .collect();
        let snap_dirs: std::collections::BTreeSet<String> = integrity
            .iter()
            .filter(|e| e.get("dir").and_then(|v| v.as_bool()).unwrap_or(false))
            .filter_map(|e| e.get("path").and_then(|v| v.as_str()).map(str::to_string))
            .collect();
        snap_files.insert("snapshot-integrity.json".into());
        let mut scan: Vec<std::path::PathBuf> = vec![install_dir.clone()];
        let mut install_dirs: Vec<std::path::PathBuf> = Vec::new();
        while let Some(dir) = scan.pop() {
            // Fail-closed scan: an unreadable install-tree directory means
            // introduced content cannot be assessed, and silently skipping it
            // would report a cleaner rollback than actually happened.
            let entries = std::fs::read_dir(&dir).map_err(|error| {
                operational_trace_error(format!(
                    "introduced-state scan of {} failed: {error}",
                    dir.display()
                ))
            })?;
            {
                for entry in entries {
                    let entry = entry.map_err(|error| {
                        operational_trace_error(format!(
                            "introduced-state scan entry failed: {error}"
                        ))
                    })?;
                    let path = entry.path();
                    // Never delete through reparse points: a junction planted
                    // in the install tree must not reach outside it.
                    let is_reparse = std::fs::symlink_metadata(&path)
                        .map(|meta| {
                            use std::os::windows::fs::MetadataExt as _;
                            meta.file_attributes() & 0x400 != 0
                        })
                        .unwrap_or(true);
                    if is_reparse {
                        // An introduced reparse point is not skipped: the link
                        // itself is product-ownable state the install created,
                        // and removing the link never touches its target. A
                        // reparse point the snapshot carries is restored below;
                        // anything else is introduced and removed here.
                        let rel = path
                            .strip_prefix(&install_dir)
                            .map(|r| r.to_string_lossy().replace('\\', "/"))
                            .unwrap_or_default();
                        if !snap_reparse.contains(&rel) {
                            // The kind of link cannot be derived from is_dir(): a
                            // broken junction reports false because the target is
                            // dead, yet it is a directory link. remove_dir on a
                            // junction or directory symlink removes only the link;
                            // remove_file covers file symlinks. Try both in that
                            // order and fail closed when neither succeeds.
                            let removal =
                                std::fs::remove_dir(&path).or_else(|_| std::fs::remove_file(&path));
                            match removal {
                                Ok(()) => removed_new += 1,
                                Err(error) => {
                                    return Err(operational_trace_error(format!(
                                        "introduced reparse link removal for {} failed: {error}",
                                        path.display()
                                    )));
                                }
                            }
                        }
                        continue;
                    }
                    if path.is_dir() {
                        install_dirs.push(path.clone());
                        scan.push(path);
                    } else if path.is_file() {
                        let rel = path
                            .strip_prefix(&install_dir)
                            .map(|r| r.to_string_lossy().replace('\\', "/"))
                            .unwrap_or_default();
                        if !snap_files.contains(&rel) {
                            match std::fs::remove_file(&path) {
                                Ok(()) => removed_new += 1,
                                Err(delete_error) => {
                                    // A locked introduced file must never be
                                    // silently ignored: it is tracked as deferred
                                    // (keeping the journal open) and removal is
                                    // scheduled at boot when possible.
                                    let display = path.display().to_string();
                                    if !deferred.iter().any(|(d, _)| d == &display) {
                                        deferred.push((display.clone(), "delete".to_string()));
                                    }
                                    match wcleaner_windows::schedule_boot_file_delete(&path) {
                                        Ok(()) => boot_deletions_scheduled.push(display),
                                        Err(schedule_error) => boot_schedule_failures.push(format!(
                                            "{display} delete: {schedule_error} (original: {delete_error})"
                                        )),
                                    }
                                }
                            }
                        }
                    }
                }
            }
        }
        // Remove empty directories the interrupted install introduced: any
        // install-tree directory the snapshot does not carry is post-snapshot
        // state. Deepest-first so parents empty out as children disappear.
        install_dirs.sort_by_key(|d| std::cmp::Reverse(d.components().count()));
        for dir in install_dirs {
            if dir == install_dir {
                continue;
            }
            let rel = dir
                .strip_prefix(&install_dir)
                .map(|r| r.to_string_lossy().replace('\\', "/"))
                .unwrap_or_default();
            if !snap_dirs.contains(&rel) {
                // Failure on a genuinely empty directory means the rollback is
                // not clean; non-empty leftovers are fine (their files were
                // either restored into or are still locked).
                if let Err(error) = std::fs::remove_dir(&dir) {
                    let still_empty = std::fs::read_dir(&dir)
                        .map(|mut remaining| remaining.next().is_none())
                        .unwrap_or(false);
                    if still_empty {
                        return Err(operational_trace_error(format!(
                            "introduced directory removal for {} failed: {error}",
                            dir.display()
                        )));
                    }
                }
            }
        }
        // Directory metadata fidelity: apply captured attributes, security
        // descriptors, and timestamps to every snapshot directory including
        // the install root. Deepest-first ordering is required: applying a
        // parent must come after its children so child restoration does not
        // perturb an already-restored parent timestamp. Missing keys mean the
        // snapshot predates directory fidelity and are skipped, not errors.
        let mut dir_entries: Vec<&serde_json::Value> = integrity
            .iter()
            .filter(|e| e.get("dir").and_then(|v| v.as_bool()).unwrap_or(false))
            .collect();
        dir_entries.sort_by_key(|e| {
            let path = e.get("path").and_then(|v| v.as_str()).unwrap_or("");
            std::cmp::Reverse(path.matches('/').count())
        });
        for entry in dir_entries {
            let rel = entry.get("path").and_then(|v| v.as_str()).unwrap_or("");
            let target = if rel.is_empty() {
                install_dir.clone()
            } else {
                install_dir.join(rel.replace('/', "\\"))
            };
            // Link-aware completeness: a manifest directory must exist as a
            // REAL directory after restore. A reparse link at its path is
            // introduced state (and a write-through vector for anything
            // restored beneath it), so it is neutralized and replaced with
            // the real directory; target-following checks would falsely
            // accept it.
            match std::fs::symlink_metadata(&target) {
                Ok(meta) if meta.file_type().is_symlink() => {
                    // Directory links yield to remove_dir, file symlinks only
                    // to remove_file; trying both covers either kind.
                    std::fs::remove_dir(&target)
                        .or_else(|_| std::fs::remove_file(&target))
                        .map_err(|error| {
                            operational_trace_error(format!(
                                "introduced directory reparse removal for {} failed: {error}",
                                target.display()
                            ))
                        })?;
                    std::fs::create_dir_all(&target).map_err(|error| {
                        operational_trace_error(format!(
                            "directory recreation for {} failed: {error}",
                            target.display()
                        ))
                    })?;
                }
                Ok(meta) if meta.is_dir() => {}
                Ok(_) => {
                    // A non-directory non-link file occupies the path:
                    // introduced state blocking restoration.
                    std::fs::remove_file(&target).map_err(|error| {
                        operational_trace_error(format!(
                            "introduced path obstruction removal for {} failed: {error}",
                            target.display()
                        ))
                    })?;
                    std::fs::create_dir_all(&target).map_err(|error| {
                        operational_trace_error(format!(
                            "directory recreation for {} failed: {error}",
                            target.display()
                        ))
                    })?;
                }
                Err(_) => {
                    // Missing entirely (e.g. an empty snapshot directory
                    // nothing else recreated): create it.
                    std::fs::create_dir_all(&target).map_err(|error| {
                        operational_trace_error(format!(
                            "directory creation for {} failed: {error}",
                            target.display()
                        ))
                    })?;
                }
            }
            // Ordering is significant: timestamps first, then security
            // descriptor, attributes last. Applying read-only before opening
            // the timestamp handle would deny the write; applying anything
            // after timestamps is safe because attribute/SD mutation does not
            // perturb directory timestamps.
            // Type validation mirrors the file path: a present key with a
            // non-u64 value is malformed metadata that must surface, not a
            // silent skip.
            let mut dir_time_bad = false;
            let typed_dir = |key: &str, bad: &mut bool| -> u64 {
                match entry.get(key) {
                    None => 0,
                    Some(value) => match value.as_u64() {
                        Some(v) => v,
                        None => {
                            *bad = true;
                            0
                        }
                    },
                }
            };
            let mod_ns = typed_dir("modified_ticks", &mut dir_time_bad);
            let acc_ns = typed_dir("accessed_ticks", &mut dir_time_bad);
            if dir_time_bad {
                restore_time_malformed += 1;
            }
            if mod_ns > 0 || acc_ns > 0 {
                // Direct FILETIME application: the full tick range is valid
                // directory state, and backup-semantics handles cover both
                // files and directories through one path. Malformed means
                // non-u64 metadata only.
                wcleaner_windows::set_file_times_filetime(
                    &target.to_string_lossy(),
                    mod_ns,
                    acc_ns,
                )
                .map_err(operational_trace_error)?;
            }
            if let Some(sd_hex) = entry.get("security_descriptor").and_then(|v| v.as_str()) {
                match decode_security_descriptor_hex(sd_hex) {
                    Some(sd_bytes) => {
                        wcleaner_windows::apply_security_descriptor_bytes(&target, &sd_bytes)
                            .map_err(|error| {
                                operational_trace_error(format!(
                                    "directory security descriptor restore for {} failed: {error}",
                                    target.display()
                                ))
                            })?;
                    }
                    None => restore_acl_failures += 1,
                }
            }
            if let Some(attrs) = entry.get("attributes").and_then(|v| v.as_u64()) {
                wcleaner_windows::set_file_attributes(&target, attrs as u32).map_err(|error| {
                    operational_trace_error(format!(
                        "directory attribute restore for {} failed: {error}",
                        target.display()
                    ))
                })?;
            }
        }
        // Final completeness verification: every manifest file must exist as a
        // REAL file (never a link) with correct bytes. A restored outcome over a
        // missing or link-shaped payload is a lie even when traversal succeeded,
        // because ancestor-link neutralization can legitimately have removed
        // introduced structure without yet recreating the payload below it.
        for entry in &integrity {
            let rel = entry.get("path").and_then(|v| v.as_str()).unwrap_or("");
            if rel.is_empty()
                || entry.get("dir").and_then(|v| v.as_bool()).unwrap_or(false)
                || entry.get("reparse").and_then(|v| v.as_str()).is_some()
            {
                continue;
            }
            let target_path = install_dir.join(rel.replace('/', "\\"));
            let real_file = std::fs::symlink_metadata(&target_path)
                .map(|meta| {
                    use std::os::windows::fs::MetadataExt as _;
                    meta.is_file() && meta.file_attributes() & 0x400 == 0
                })
                .unwrap_or(false);
            if !real_file {
                return Err(operational_trace_error(format!(
                    "rollback completeness failed: {rel} is missing or is not a real file after restore",
                )));
            }
        }

        // The journal is cleared ONLY when nothing remains deferred; while a
        // locked file is outstanding, the journal persists so a later
        // invocation can complete the restore.
        // Two distinct degradation classes, never merged: descriptors the
        // snapshot could not capture (uncapturable at snapshot time, a
        // permission/ownership limitation) versus descriptors whose captured
        // metadata is malformed at restore time (corrupt producer metadata,
        // a correctness defect class). Only the malformed class degrades the
        // typed outcome, and both are audited durably before the journal is
        // deleted so the degradation survives journal cleanup.
        let acl_uncaptured = journal
            .get("rollback_acl_uncaptured")
            .and_then(|v| v.as_u64())
            .unwrap_or(0);
        let acl_malformed = restore_acl_failures as u64;
        let time_malformed = restore_time_malformed as u64;
        let time_mismatch = restore_time_mismatch as u64;
        let acl_note = if acl_uncaptured + acl_malformed + time_malformed + time_mismatch > 0 {
            serde_json::json!(format!(
                "WARNING: {acl_uncaptured} uncapturable + {acl_malformed} malformed security descriptor(s) + {time_malformed} malformed timestamp metadata + {time_mismatch} timestamp fidelity mismatch(es); fidelity is partial"
            ))
        } else {
            serde_json::json!(null)
        };
        let base_outcome = if deferred.is_empty() {
            "restored"
        } else {
            "restore_partially_deferred"
        };
        // Both degradation classes type the outcome: uncapturable descriptors
        // are a fidelity limitation the operator must see in the machine-
        // readable result, not only in a warning string.
        let typed_outcome =
            if (acl_malformed > 0 || acl_uncaptured > 0 || time_malformed > 0 || time_mismatch > 0)
                && deferred.is_empty()
            {
                "restored_with_warnings"
            } else {
                base_outcome
            };
        if acl_uncaptured + acl_malformed + time_malformed + time_mismatch > 0 {
            // Durable audit: the journal is deleted on completion, so the
            // degradation record is appended to a recovery audit log first.
            if let Some(parent) = std::path::Path::new(snapshot).parent() {
                let audit = serde_json::json!({
                    "epoch_seconds": std::time::SystemTime::now()
                        .duration_since(std::time::UNIX_EPOCH)
                        .map(|d| d.as_secs())
                        .unwrap_or(0),
                    "target_version": target_version,
                    "outcome": typed_outcome,
                    "acl_uncaptured": acl_uncaptured,
                    "acl_malformed": acl_malformed,
                    "time_malformed": time_malformed,
                    "time_mismatch": time_mismatch,
                    "files_restored": restored,
                });
                // Fail-closed: an audit that cannot be written means the
                // degradation record would vanish with the journal. Refuse
                // before deletion so the journal survives for retry.
                let mut file = std::fs::OpenOptions::new()
                    .create(true)
                    .append(true)
                    .open(parent.join("recovery-audit.log"))
                    .map_err(|error| {
                        operational_trace_error(format!(
                            "recovery audit write failed: {error}; journal retained",
                        ))
                    })?;
                use std::io::Write as _;
                writeln!(
                    file,
                    "{}",
                    serde_json::to_string(&audit).unwrap_or_default()
                )
                .map_err(|error| {
                    operational_trace_error(format!(
                        "recovery audit append failed: {error}; journal retained",
                    ))
                })?;
                // The audit record is the durable evidence of a degraded
                // restore; it must reach stable storage before the journal
                // it justifies deleting is removed.
                file.sync_all().map_err(|error| {
                    operational_trace_error(format!(
                        "recovery audit flush failed: {error}; journal retained",
                    ))
                })?;
            }
        }
        let recovery_notice = if deferred.is_empty() {
            // Deterministic staging cleanup: once nothing remains deferred,
            // the staged boot copies have either been consumed by the boot or
            // are no longer needed; both cases are terminal.
            if let Some(root) = std::path::Path::new(snapshot).parent() {
                let _ = std::fs::remove_dir_all(root.join("boot-staging"));
            }
            std::fs::remove_file(&journal_path).map_err(|error| {
                operational_trace_error(format!(
                    "restored-update journal deletion failed for {}: {error}",
                    journal_path.display()
                ))
            })?;
            None
        } else {
            let mut updated = journal.clone();
            updated["state"] = serde_json::json!("restore_deferred");
            updated["deferred_locked_files"] = serde_json::json!(
                deferred
                    .iter()
                    .map(|(path, kind)| serde_json::json!({"path": path, "kind": kind}))
                    .collect::<Vec<_>>()
            );
            updated["pending_boot_replacements"] = serde_json::json!(boot_scheduled.clone());
            updated["pending_boot_deletions"] = serde_json::json!(boot_deletions_scheduled.clone());
            write_update_journal(&journal_path, &serde_json::to_string_pretty(&updated)?).map_err(
                |error| {
                    operational_trace_error(format!(
                        "deferred-state journal write failed for {}: {error}",
                        journal_path.display()
                    ))
                },
            )?;
            Some(UpdateRecoveryNotice::after_deferred_restore(
                !boot_scheduled.is_empty(),
                !boot_deletions_scheduled.is_empty(),
            ))
        };
        let notice = wcleaner_windows::write_update_recovery_notice(
            &update_journal_key_fingerprint(&journal_key),
            recovery_notice,
        );
        // ACL fidelity degradation must be visible: an uncaptured-descriptor
        // count above zero means the restore is byte-and-attribute exact but
        // not ACL exact, and reporting plain restored would overstate it.
        return Ok(with_desktop_notice_warning(
            serde_json::json!({
                "outcome": typed_outcome,
                "target_version": target_version,
                "acl_uncaptured": acl_uncaptured,
                "acl_malformed": acl_malformed,
                "time_malformed": time_malformed,
                "time_mismatch": time_mismatch,
                "acl_warning": acl_note,
                "files_restored": restored,
                "introduced_files_removed": removed_new,
                "deferred_locked_files": deferred.iter().map(|(path, kind)| format!("{kind}:{path}")).collect::<Vec<_>>(),
                "boot_replacements_scheduled": boot_scheduled,
                "boot_deletions_scheduled": boot_deletions_scheduled,
                "reparse_points_restored": reparse_restored,
                "boot_replacement_failures": boot_schedule_failures,
                "note": "locked running files are replaced at next boot via MoveFileEx; journal clears only when no deferred files remain",
            }),
            notice,
        ));
    }
    Ok(serde_json::json!({
        "outcome": "interrupted_upgrade_detected",
        "target_version": target_version,
        "current_version": current,
        "rollback_snapshot": journal.get("rollback_snapshot"),
        "journal": journal,
        "note": "run `update recover --restore --confirm` to restore the pre-upgrade installation snapshot",
    }))
}

fn catalog_cache_root() -> std::path::PathBuf {
    std::env::var_os("LOCALAPPDATA")
        .map(std::path::PathBuf::from)
        .unwrap_or_else(std::env::temp_dir)
        .join("WCleaner")
        .join("CatalogCache")
}

fn catalog_trust_store_path() -> std::path::PathBuf {
    std::env::var_os("LOCALAPPDATA")
        .map(std::path::PathBuf::from)
        .unwrap_or_else(std::env::temp_dir)
        .join("WCleaner")
        .join("catalog-trusted-keys.json")
}

fn run_catalog_command(command: CatalogCommand) -> anyhow::Result<()> {
    match command {
        CatalogCommand::Refresh { config } => {
            run_catalog_refresh(&config)?;
        }
        CatalogCommand::Search {
            name,
            version,
            locale,
            product_id,
            architecture,
            trace_library,
        } => {
            let trust_path = catalog_trust_store_path();
            let keys = wcleaner_catalog::load_trusted_key_store(&trust_path).map_err(|error| {
                target_invalid(format!(
                    "catalog trust store unavailable at {}: {error}",
                    trust_path.display()
                ))
            })?;
            let cache = wcleaner_catalog::CatalogCache::new(catalog_cache_root());
            let now = std::time::SystemTime::now()
                .duration_since(std::time::UNIX_EPOCH)
                .map(|d| d.as_secs())
                .unwrap_or(0);
            let cached = cache.load_last_known_good(&keys, now).map_err(|error| {
                operational_trace_error(format!(
                    "no usable signed catalog cache: {error}; catalog search is offline-safe and never fabricates matches"
                ))
            })?;
            let catalog_index_version = cached.index_version;
            let matcher = wcleaner_catalog_matching::CatalogMatcher::from_owned_cached(cached);
            let arch = architecture.as_deref().map(|token| match token {
                "x64" => Ok(wcleaner_tracing::TraceArchitecture::X64),
                "x86" => Ok(wcleaner_tracing::TraceArchitecture::X86),
                "arm64" => Ok(wcleaner_tracing::TraceArchitecture::Arm64),
                other => Err(target_invalid(format!(
                    "unknown architecture {other:?}; expected x64, x86, or arm64"
                ))),
            });
            let arch = match arch {
                Some(Ok(a)) => Some(a),
                Some(Err(error)) => return Err(error),
                None => None,
            };
            let query = wcleaner_catalog_matching::InstalledProgramQuery {
                product_id,
                display_name: name.clone(),
                version,
                locale,
                architecture: arch,
            };
            let report = matcher.match_program(&query);
            let summary = catalog_evidence::match_summary(&report);
            let local_trace_logs = catalog_evidence::local_logs_for_query(&trace_library, &query);
            println!(
                "{}",
                serde_json::to_string_pretty(&serde_json::json!({
                    "query": query,
                    "outcome": summary["outcome"],
                    "recommendation": report.recommendation,
                    "freshness": report.freshness,
                    "candidates": summary["candidates"],
                    "nearest": summary["nearest"],
                    "cache_issues": report.cache_issues,
                    "explanations": report.explanations,
                    "catalog_index_version": catalog_index_version,
                    "local_trace_logs": local_trace_logs,
                    "read_only": true,
                    "execution_authorized": false,
                }))?
            );
        }
    }
    Ok(())
}

fn run_catalog_refresh(config_path: &str) -> anyhow::Result<()> {
    let config = wcleaner_catalog_transport::load_transport_config(config_path)
        .map_err(|error| target_invalid(format!("catalog transport config rejected: {error}")))?;
    let trust_path = catalog_trust_store_path();
    let keys = wcleaner_catalog::load_trusted_key_store(&trust_path).map_err(|error| {
        target_invalid(format!(
            "catalog trust store unavailable at {}: {error}",
            trust_path.display()
        ))
    })?;
    let tls_config = ureq::tls::TlsConfig::builder()
        .provider(ureq::tls::TlsProvider::NativeTls)
        .root_certs(ureq::tls::RootCerts::PlatformVerifier)
        .build();
    let agent = ureq::Agent::config_builder()
        .timeout_global(Some(std::time::Duration::from_secs(60)))
        .tls_config(tls_config)
        .build()
        .new_agent();
    let mut transport = wcleaner_catalog_transport::UreqTransport::new(agent);
    if let Some(rate) = config.max_download_bytes_per_second {
        transport = transport.with_bandwidth_limit(rate);
    }
    let mut downloader = wcleaner_catalog_transport::CatalogDownloader::new(transport);
    if let (Some(max_index), Some(max_bundle)) = (config.max_index_bytes, config.max_bundle_bytes) {
        downloader = downloader.with_limits(max_index, max_bundle);
    }
    let cache = wcleaner_catalog::CatalogCache::new(catalog_cache_root());
    let now = std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .map(|d| d.as_secs())
        .unwrap_or(0);
    let mirrors: Vec<&str> = config.mirrors.iter().map(|m| m.as_str()).collect();
    let report = downloader
        .download_and_install_from_mirrors(&mirrors, &cache, &keys, now)
        .map_err(|error| {
            operational_trace_error(format!(
                "catalog refresh failed: {error}; existing offline cache is unchanged"
            ))
        })?;
    println!(
        "{}",
        serde_json::to_string_pretty(&serde_json::json!({
            "outcome": "refreshed",
            "report": format!("{report:?}"),
        }))?
    );
    Ok(())
}

fn help_index_embedded() -> anyhow::Result<wcleaner_help::HelpIndex> {
    // The checked-in index ships embedded: help must work offline from any
    // install layout without depending on a documentation directory existing.
    wcleaner_help::HelpIndex::embedded()
        .map_err(|error| operational_trace_error(format!("help index invalid: {error}")))
}

fn run_help_command(query: Option<&str>, full: bool) -> anyhow::Result<()> {
    let index = help_index_embedded()?;
    match query {
        None => {
            let topics: Vec<serde_json::Value> = index
                .topics
                .iter()
                .map(|topic| {
                    serde_json::json!({
                        "topic_id": topic.topic_id,
                        "module": topic.module,
                        "title": topic.title,
                        "summary": topic.summary,
                    })
                })
                .collect();
            println!(
                "{}",
                serde_json::to_string_pretty(&serde_json::json!({
                    "outcome": "topics",
                    "count": topics.len(),
                    "topics": topics,
                }))?
            );
        }
        Some(text) => {
            let exact: Vec<_> = index
                .topics
                .iter()
                .filter(|topic| topic.topic_id == text)
                .collect();
            let matches: Vec<_> = if exact.is_empty() {
                index.search(text)
            } else {
                exact
            };
            if matches.is_empty() {
                println!(
                    "{}",
                    serde_json::to_string_pretty(&serde_json::json!({
                        "outcome": "no_match",
                        "query": text,
                    }))?
                );
                return Ok(());
            }
            if full && matches.len() == 1 {
                let content = wcleaner_help::document_text(&matches[0].document)
                    .ok_or_else(|| operational_trace_error("built-in help guide unavailable"))?;
                println!("{content}");
                return Ok(());
            }
            let out: Vec<serde_json::Value> = matches
                .iter()
                .map(|topic| {
                    serde_json::json!({
                        "topic_id": topic.topic_id,
                        "module": topic.module,
                        "title": topic.title,
                        "summary": topic.summary,
                        "destructive": topic.destructive,
                        "requires_elevation": topic.requires_elevation,
                        "cli_command": topic.cli_command,
                    })
                })
                .collect();
            println!(
                "{}",
                serde_json::to_string_pretty(&serde_json::json!({
                    "outcome": "matches",
                    "count": out.len(),
                    "topics": out,
                }))?
            );
        }
    }
    Ok(())
}

fn run_diagnostics_export(
    output: &std::path::Path,
    confirm_reviewed: bool,
    database: Option<&std::path::Path>,
) -> anyhow::Result<()> {
    use wcleaner_diagnostics::{
        DiagnosticApplication, DiagnosticInput, configured_user_names, local_system_identity,
        prepare_export, review_in_terminal, support_sections, write_approved_export,
    };
    let generated = std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .map(|d| d.as_secs())
        .unwrap_or(0);
    let sections = support_sections(&default_history_database(), database).map_err(|_| {
        operational_trace_error("Cannot read diagnostic history; check the database and permissions. Nothing was written.")
    })?;
    let input = DiagnosticInput {
        export_id: format!("diagnostics-{generated}-{}", std::process::id()),
        generated_epoch_seconds: generated,
        application: DiagnosticApplication {
            name: "wcleaner".into(),
            version: env!("CARGO_PKG_VERSION").to_string(),
            commit: None,
        },
        system: local_system_identity(),
        user_names: configured_user_names(),
        sections,
    };
    let prepared = prepare_export(input).map_err(|error| {
        operational_trace_error(format!("diagnostic export preparation failed: {error}"))
    })?;
    if !confirm_reviewed {
        println!("{}", prepared.review_text);
        println!(
            "{}",
            serde_json::to_string_pretty(&serde_json::json!({
                "outcome": "review_required",
                "note": "nothing written; run with --confirm-reviewed from an interactive terminal to inspect a fresh preview and type EXPORT",
            }))?
        );
        return Ok(());
    }
    let approval = review_in_terminal(&prepared, output)
        .map_err(|error| match error {
            wcleaner_diagnostics::DiagnosticError::InteractiveReviewRequired => {
                approval_required(error.to_string())
            }
            _ => operational_trace_error(error.to_string()),
        })?
        .ok_or_else(|| approval_required("diagnostic export cancelled; nothing was written"))?;
    write_approved_export(output, &prepared, &approval).map_err(|error| {
        operational_trace_error(format!("diagnostic export write failed: {error}"))
    })?;
    println!(
        "{}",
        serde_json::to_string_pretty(&serde_json::json!({
            "outcome": "exported",
            "path": output.display().to_string(),
            "note": "local file only; no upload or telemetry occurred",
        }))?
    );
    Ok(())
}

fn run_picker_launch(desktop_path: Option<PathBuf>) -> anyhow::Result<()> {
    let desktop_path = if let Some(path) = desktop_path {
        path
    } else {
        let executable = std::env::current_exe().map_err(|error| {
            operational_trace_error(format!("current executable unavailable: {error}"))
        })?;
        executable
            .parent()
            .ok_or_else(|| blocked_by_state("current executable has no installation directory"))?
            .join("wcleaner-desktop.exe")
    };
    if !desktop_path.is_file() {
        return Err(blocked_by_state(format!(
            "desktop executable is missing at {}; reinstall WCleaner before launching the picker",
            desktop_path.display()
        )));
    }
    match wcleaner_windows::current_process_is_elevated() {
        Some(true) => {
            return Err(blocked_by_state(
                "picker launch from an elevated CLI is refused because the desktop UI must remain unelevated; run the command from a standard unelevated shell",
            ));
        }
        Some(false) => {}
        None => {
            return Err(operational_trace_error(
                "could not determine process elevation before launching the picker",
            ));
        }
    }
    let child = std::process::Command::new(&desktop_path)
        .arg("--picker")
        .spawn()
        .map_err(|error| {
            operational_trace_error(format!(
                "failed to launch desktop picker {}: {error}",
                desktop_path.display()
            ))
        })?;
    print_operation_output(&serde_json::json!({
        "status": "picker_launched",
        "desktop_path": desktop_path.display().to_string(),
        "process_id": child.id(),
        "ui_elevation": "caller-verified-unelevated",
        "note": "picker runs as a separate unelevated desktop process; close it with Escape",
    }))?;
    Ok(())
}

fn cleanup_completed_rollback_snapshot(
    journal: &serde_json::Value,
    program_data: &std::path::Path,
) -> bool {
    let Some(root) = journal.get("rollback_snapshot").and_then(|v| v.as_str()) else {
        return false;
    };
    // Cleanup deletes only the exact real snapshot root this product
    // generates, not merely any descendant of the namespace. Canonicalizing
    // the root itself would follow a final-component junction before the
    // comparison and could turn the check into authorization to delete the
    // link target. Compare the canonical parent namespace plus the exact
    // final component instead, and refuse reparse-shaped namespace or root
    // entries outright.
    let previous_version = journal
        .get("previous_version")
        .and_then(|v| v.as_str())
        .unwrap_or("");
    let version_shape_valid = !previous_version.is_empty()
        && previous_version
            .chars()
            .all(|c| c.is_ascii_alphanumeric() || c == '.' || c == '-');
    let wcleaner_root = program_data.join("WCleaner");
    let rollback_base = wcleaner_root.join("UpdateRollback");
    let expected = rollback_base.join(format!("v{previous_version}"));
    let root_path = std::path::Path::new(root);
    if !version_shape_valid
        || !root_path.is_absolute()
        || wcleaner_windows::path_is_reparse_point(&wcleaner_root)
        || wcleaner_windows::path_is_reparse_point(&rollback_base)
        || wcleaner_windows::path_is_reparse_point(root_path)
        || root_path.file_name() != expected.file_name()
    {
        return false;
    }
    let Some(root_parent) = root_path.parent() else {
        return false;
    };
    match (
        std::fs::canonicalize(root_parent),
        std::fs::canonicalize(&rollback_base),
    ) {
        (Ok(parent), Ok(base)) if parent == base => std::fs::remove_dir_all(root_path).is_ok(),
        _ => false,
    }
}

fn run_update_command(command: UpdateCommand) -> anyhow::Result<()> {
    // Includes compatibility aliases, scheduled entrypoints and MSI journal completion.
    if !wcleaner_windows::standalone_updates_allowed() {
        return Err(target_invalid(wcleaner_windows::STANDALONE_UPDATE_BLOCKED));
    }
    match command {
        UpdateCommand::Download {
            manifest,
            signer_thumbprint,
            update_key_id,
            update_verifying_key,
            allow_unsigned_manifest,
        } => {
            let trust = UpdateManifestTrust {
                key_id: update_key_id,
                verifying_key: update_verifying_key,
                allow_unsigned: allow_unsigned_manifest,
            };
            let staged = stage_update_package(&manifest, &signer_thumbprint, &trust)?;
            println!("{}", serde_json::to_string_pretty(&staged)?);
        }
        UpdateCommand::Apply {
            staged_package,
            expected_version,
            expected_sha256,
            confirm,
            silent,
            signer_thumbprint,
        } => {
            let outcome = apply_staged_update(
                &staged_package,
                &expected_version,
                &expected_sha256,
                confirm,
                silent,
                &signer_thumbprint,
            )?;
            println!("{}", serde_json::to_string_pretty(&outcome)?);
        }
        UpdateCommand::Recover { restore, confirm } => {
            let outcome = recover_update_journal(restore, confirm)?;
            println!("{}", serde_json::to_string_pretty(&outcome)?);
        }
        UpdateCommand::Complete {} => {
            let journal_path = update_journal_path();
            if !journal_path.exists() {
                println!(
                    "{}",
                    serde_json::to_string_pretty(&serde_json::json!({
                        "outcome": "no_pending_update",
                        "note": "no update journal present; nothing to complete",
                    }))?
                );
                return Ok(());
            }
            let journal_key = validated_update_journal_key().map_err(|error| {
                operational_trace_error(format!("update journal refused: {error}"))
            })?;
            let text = read_update_journal(&journal_path, &journal_key).map_err(|error| {
                operational_trace_error(format!("update journal refused: {error}"))
            })?;
            let journal: serde_json::Value = serde_json::from_str(&text).map_err(|error| {
                operational_trace_error(format!("update journal corrupt: {error}"))
            })?;
            let target_version = journal
                .get("version")
                .and_then(|v| v.as_str())
                .unwrap_or("");
            if env!("CARGO_PKG_VERSION") != target_version {
                return Err(operational_trace_error(format!(
                    "update completion refused: running version {} does not match journaled target {target_version}",
                    env!("CARGO_PKG_VERSION")
                )));
            }
            // Completion is a durable two-step contract: first record
            // state=upgrade_completed inside the journal itself, so even a
            // failed deletion leaves a journal that correctly reads as
            // completed rather than interrupted; only then remove it. Both
            // steps are fail-closed: write or delete errors are reported.
            let mut completed = journal.clone();
            completed["state"] = serde_json::json!("upgrade_completed");
            let completed_text = serde_json::to_string_pretty(&completed)?;
            let completed_envelope = update_journal_envelope(&completed_text).map_err(|error| {
                operational_trace_error(format!(
                    "completion journal protection failed for {}: {error}",
                    journal_path.display()
                ))
            })?;
            if atomic_write_file(&journal_path, &completed_envelope).is_err() {
                // Fallback ordering contract: when the atomic replace fails
                // (for example a scanner holds the journal open without delete
                // sharing), the completion marker must still land. An in-place
                // write succeeds under read/write sharing where a replace cannot;
                // the tiny crash window is the price of never stranding a
                // completed upgrade in the interrupted state. The fallback
                // carries the same authenticated envelope — protection is part
                // of the content, not of the write mechanism.
                std::fs::write(&journal_path, &completed_envelope).map_err(|error| {
                    operational_trace_error(format!(
                        "completion marker write failed for {}: {error}",
                        journal_path.display()
                    ))
                })?;
            }
            std::fs::remove_file(&journal_path).map_err(|error| {
                operational_trace_error(format!(
                    "journal deletion after completion failed for {}: {error}",
                    journal_path.display()
                ))
            })?;
            // Successful completion is terminal for the rollback snapshot:
            // the upgrade is confirmed working, so the pre-upgrade state it
            // preserves is dead weight (~100MB per version). Cleanup is
            // best-effort deliberately — a locked file must not fail an
            // otherwise-completed update — but the attempt is honest and the
            // removal targets only the journal-recorded snapshot root.
            let program_data = std::env::var_os("PROGRAMDATA")
                .map(std::path::PathBuf::from)
                .unwrap_or_else(std::env::temp_dir);
            let notice = wcleaner_windows::write_update_recovery_notice(
                &update_journal_key_fingerprint(&journal_key),
                None,
            );
            let snapshot_cleaned = cleanup_completed_rollback_snapshot(&journal, &program_data);
            let outcome = with_desktop_notice_warning(
                serde_json::json!({
                    "outcome": "upgrade_completed",
                    "version": target_version,
                    "rollback_snapshot_cleaned": snapshot_cleaned,
                    "note": "installer-invoked completion; journal cleared",
                }),
                notice,
            );
            println!("{}", serde_json::to_string_pretty(&outcome)?);
        }
        UpdateCommand::Schedule {
            action,
            manifest,
            signer_thumbprint,
            update_key_id,
            update_verifying_key,
        } => {
            let outcome = manage_update_schedule(
                &action,
                manifest.as_deref(),
                signer_thumbprint.as_deref(),
                update_key_id.as_deref(),
                update_verifying_key.as_deref(),
            )?;
            println!("{}", serde_json::to_string_pretty(&outcome)?);
        }
        UpdateCommand::CompatibilitySilent {} => {
            let outcome = run_compatibility_silent_update()?;
            println!("{}", serde_json::to_string_pretty(&outcome)?);
        }
        UpdateCommand::RunScheduled {} => {
            let outcome = run_scheduled_update_check()?;
            println!("{}", serde_json::to_string_pretty(&outcome)?);
        }
        UpdateCommand::SignManifest {
            manifest,
            signing_key_file,
            key_id,
            print_verifying_key,
        } => {
            let seed = std::fs::read_to_string(&signing_key_file)
                .map_err(|error| target_invalid(format!("signing key file unreadable: {error}")))?;
            if print_verifying_key {
                let hex = wcleaner_core::update::update_verifying_key_hex(seed.trim())
                    .map_err(|error| target_invalid(format!("invalid signing seed: {error}")))?;
                println!(
                    "{}",
                    serde_json::to_string_pretty(&serde_json::json!({
                        "verifying_key": hex,
                    }))?
                );
            } else {
                let manifest_path =
                    manifest.ok_or_else(|| target_invalid("signing requires --manifest"))?;
                let key_id = key_id.ok_or_else(|| target_invalid("signing requires --key-id"))?;
                let document = std::fs::read_to_string(&manifest_path)
                    .map_err(|error| target_invalid(format!("manifest unreadable: {error}")))?;
                let signed =
                    wcleaner_core::update::sign_update_manifest(&document, &key_id, seed.trim())
                        .map_err(|error| target_invalid(format!("signing failed: {error}")))?;
                println!("{}", serde_json::to_string_pretty(&signed)?);
            }
        }
        UpdateCommand::Check {
            manifest,
            signer_thumbprint,
            update_key_id,
            update_verifying_key,
            allow_unsigned_manifest,
        } => {
            let trust = UpdateManifestTrust {
                key_id: update_key_id,
                verifying_key: update_verifying_key,
                allow_unsigned: allow_unsigned_manifest,
            };
            if signer_thumbprint.len() != 40
                || !signer_thumbprint
                    .bytes()
                    .all(|byte| byte.is_ascii_hexdigit())
            {
                return Err(target_invalid(
                    "--signer-thumbprint must be a 40-character hex sha1 thumbprint",
                ));
            }
            let parsed = resolve_update_manifest(&manifest, &trust)?;
            // Manifests use release-architecture tokens; Rust uses llvm
            // target arch names.
            let architecture = match std::env::consts::ARCH {
                "x86_64" => "x64",
                "aarch64" => "arm64",
                other => other,
            };
            let outcome = wcleaner_core::update::evaluate_update(
                &parsed,
                env!("CARGO_PKG_VERSION"),
                architecture,
                &signer_thumbprint,
                wcleaner_windows::os_build_number().unwrap_or(0),
            )
            .map_err(|error| target_invalid(format!("update evaluation failed: {error}")))?;
            let json = match &outcome {
                wcleaner_core::update::UpdateCheckOutcome::UpdateAvailable {
                    version,
                    size_bytes,
                    release_notes_url,
                } => serde_json::json!({
                    "outcome": "update_available",
                    "version": version,
                    "size_bytes": size_bytes,
                    "release_notes_url": release_notes_url,
                    "current_version": env!("CARGO_PKG_VERSION"),
                }),
                wcleaner_core::update::UpdateCheckOutcome::AlreadyCurrent { current_version } => {
                    serde_json::json!({
                        "outcome": "already_current",
                        "current_version": current_version,
                    })
                }
                wcleaner_core::update::UpdateCheckOutcome::NoSuitablePackage => {
                    serde_json::json!({
                        "outcome": "no_suitable_package",
                        "current_version": env!("CARGO_PKG_VERSION"),
                    })
                }
            };
            let cache_result = record_update_check_cache(
                &manifest,
                &signer_thumbprint,
                trust.key_id.as_deref(),
                trust.verifying_key.as_deref(),
                &outcome,
            );
            let json = with_update_check_cache_result(json, cache_result);
            println!("{}", serde_json::to_string_pretty(&json)?);
        }
    }
    Ok(())
}

fn run_settings_command(command: SettingsCommand) -> anyhow::Result<()> {
    match command {
        SettingsCommand::Show => {
            println!(
                "{}",
                wcleaner_core::settings::serialize_settings(
                    &wcleaner_core::settings::load_settings()
                )
                .map_err(|error| anyhow::anyhow!(error))?
            );
        }
        SettingsCommand::Export { path } => {
            let settings = wcleaner_core::settings::load_settings();
            let document =
                wcleaner_core::settings::serialize_settings(&settings).map_err(|error| {
                    target_invalid(format!("settings serialization failed: {error}"))
                })?;
            std::fs::write(&path, document).map_err(|error| {
                target_invalid(format!("cannot write settings export {path}: {error}"))
            })?;
            println!("{}", serde_json::json!({"exported": true, "path": path}));
        }
        SettingsCommand::Import { path } => {
            let document = std::fs::read_to_string(&path).map_err(|error| {
                target_invalid(format!("cannot read settings import {path}: {error}"))
            })?;
            let settings = wcleaner_core::settings::parse_settings(&document)
                .map_err(|error| target_invalid(format!("invalid settings import: {error}")))?;
            wcleaner_core::settings::save_settings(&settings)
                .map_err(|error| anyhow::anyhow!(error))?;
            println!(
                "{}",
                serde_json::json!({"imported": true, "theme": format!("{:?}", settings.theme)})
            );
        }
    }
    Ok(())
}

fn expand_junk_presets(presets: &[String]) -> anyhow::Result<Vec<PathBuf>> {
    let mut roots: Vec<PathBuf> = Vec::new();
    for preset in presets {
        let mut push = |path: PathBuf| {
            if !roots.contains(&path) {
                roots.push(path);
            }
        };
        match preset.as_str() {
            // Every preset location is a well-known disposable Windows store;
            // none may ever contain operator-authored content by design.
            "temp" => {
                if let Some(temp) = std::env::var_os("TEMP") {
                    push(PathBuf::from(temp));
                }
                push(PathBuf::from(r"C:\Windows\Temp"));
            }
            "dumps" => {
                push(PathBuf::from(r"C:\Windows\Minidump"));
                if let Some(local) = std::env::var_os("LOCALAPPDATA") {
                    push(PathBuf::from(local).join("CrashDumps"));
                }
            }
            "error-reports" => {
                if let Some(local) = std::env::var_os("LOCALAPPDATA") {
                    push(
                        PathBuf::from(local)
                            .join("Microsoft")
                            .join("Windows")
                            .join("WER"),
                    );
                }
                push(PathBuf::from(r"C:\ProgramData\Microsoft\Windows\WER"));
            }
            "thumbnails" => {
                if let Some(local) = std::env::var_os("LOCALAPPDATA") {
                    push(
                        PathBuf::from(local)
                            .join("Microsoft")
                            .join("Windows")
                            .join("Explorer"),
                    );
                }
            }
            "windows-update" => {
                push(PathBuf::from(r"C:\Windows\SoftwareDistribution\Download"));
            }
            "browser-cache" => {
                // Only pure cache stores: never cookies, sessions, or user
                // data. Chromium Cache/Code Cache and Firefox cache2 are
                // regenerated by the browser when absent.
                for profile in wcleaner_windows::browser_profile_roots_for_current_user() {
                    let root = &profile.root;
                    for relative in [
                        vec!["Cache"],
                        vec!["Cache", "Cache_Data"],
                        vec!["Code Cache"],
                        vec!["cache2"],
                    ] {
                        let mut candidate = root.clone();
                        for part in relative {
                            candidate = candidate.join(part);
                        }
                        push(candidate);
                    }
                }
            }
            other => {
                return Err(target_invalid(format!(
                    "unknown junk preset {other:?}; known presets: temp, dumps, error-reports, thumbnails, windows-update, browser-cache"
                )));
            }
        }
    }
    Ok(roots)
}

fn report_runtime_error(error: anyhow::Error) -> std::process::ExitCode {
    let code = error
        .downcast_ref::<CliExitError>()
        .map(|cli_error| cli_error.code)
        .unwrap_or(EXIT_OPERATIONAL_FAILURE);
    let chain = error
        .chain()
        .map(std::string::ToString::to_string)
        .collect::<Vec<_>>();
    eprintln!(
        "{}",
        serde_json::json!({
            "error": {
                "class": cli_error_class(code),
                "exit_code": code,
                "message": error.to_string(),
                "chain": chain,
            }
        })
    );
    std::process::ExitCode::from(code)
}

fn main() -> std::process::ExitCode {
    tracing_subscriber::fmt()
        .with_env_filter(tracing_subscriber::EnvFilter::from_default_env())
        .init();
    let cli = match Cli::try_parse_from(compatibility_args()) {
        Ok(cli) => cli,
        Err(error) => {
            if matches!(
                error.kind(),
                clap::error::ErrorKind::DisplayHelp | clap::error::ErrorKind::DisplayVersion
            ) {
                let _ = error.print();
                return std::process::ExitCode::SUCCESS;
            }
            let message = error.to_string();
            eprintln!(
                "{}",
                serde_json::json!({
                    "error": {
                        "class": cli_error_class(EXIT_SYNTAX_ERROR),
                        "exit_code": EXIT_SYNTAX_ERROR,
                        "kind": format!("{:?}", error.kind()),
                        "message": message.clone(),
                        "chain": [message],
                    }
                })
            );
            return std::process::ExitCode::from(EXIT_SYNTAX_ERROR);
        }
    };
    match run_parsed(cli) {
        Ok(()) => std::process::ExitCode::SUCCESS,
        Err(error) => report_runtime_error(error),
    }
}

fn normalized_forced_path_identity(path: &std::path::Path) -> String {
    path.display()
        .to_string()
        .replace('/', "\\")
        .trim_end_matches('\\')
        .to_ascii_lowercase()
}

fn canonical_forced_path_identity(path: &std::path::Path) -> Option<String> {
    let canonical = path.canonicalize().ok()?;
    let text = canonical.display().to_string().replace('/', "\\");
    let without_verbatim = text
        .strip_prefix(r"\\?\")
        .or_else(|| text.strip_prefix(r"\??\"))
        .unwrap_or(&text);
    let normalized = if let Some(unc) = without_verbatim.strip_prefix(r"UNC\") {
        format!(r"\\{unc}")
    } else {
        without_verbatim.to_string()
    };
    Some(normalized.trim_end_matches('\\').to_ascii_lowercase())
}

fn forced_path_identity_is_drive_root(normalized: &str) -> bool {
    normalized.len() == 2
        && normalized.ends_with(':')
        && normalized
            .chars()
            .next()
            .is_some_and(|character| character.is_ascii_alphabetic())
}

fn push_forced_path_identity_variants(roots: &mut Vec<String>, path: &std::path::Path) {
    roots.push(normalized_forced_path_identity(path));
    if let Some(canonical) = canonical_forced_path_identity(path) {
        roots.push(canonical);
    }
}

fn forced_machine_root_identities() -> Vec<String> {
    let mut roots = vec![
        r"c:\program files".to_string(),
        r"c:\program files (x86)".to_string(),
        r"c:\programdata".to_string(),
        r"c:\users\public".to_string(),
        r"c:\windows".to_string(),
    ];
    for variable in [
        "ProgramFiles",
        "ProgramFiles(x86)",
        "PROGRAMDATA",
        "PUBLIC",
        "WINDIR",
        "SystemRoot",
    ] {
        if let Some(value) = std::env::var_os(variable) {
            push_forced_path_identity_variants(&mut roots, &PathBuf::from(value));
        }
    }
    roots.retain(|root| !root.is_empty());
    roots.sort();
    roots.dedup();
    roots
}

fn validate_forced_scan_path(path: &std::path::Path) -> anyhow::Result<()> {
    let normalized = normalized_forced_path_identity(path);
    let mut broad_roots = forced_machine_root_identities();
    broad_roots.push(r"c:\users".to_string());
    if let Some(user_profile) = std::env::var_os("USERPROFILE") {
        let user_profile = PathBuf::from(user_profile);
        push_forced_path_identity_variants(&mut broad_roots, &user_profile);
        if let Some(parent) = user_profile.parent() {
            push_forced_path_identity_variants(&mut broad_roots, parent);
        }
    }
    broad_roots.retain(|root| !root.is_empty());
    broad_roots.sort();
    broad_roots.dedup();
    if forced_path_identity_is_drive_root(&normalized) || broad_roots.contains(&normalized) {
        return Err(target_invalid(format!(
            "forced scan path is too broad and must identify a specific application remnant: {}",
            path.display()
        )));
    }
    let metadata = std::fs::symlink_metadata(path).map_err(|error| {
        target_invalid(format!(
            "forced scan path metadata unavailable before scan: {error}"
        ))
    })?;
    let reparse_point = {
        #[cfg(windows)]
        {
            use std::os::windows::fs::MetadataExt;
            const FILE_ATTRIBUTE_REPARSE_POINT: u32 = 0x400;
            metadata.file_attributes() & FILE_ATTRIBUTE_REPARSE_POINT != 0
        }
        #[cfg(not(windows))]
        {
            metadata.file_type().is_symlink()
        }
    };
    if reparse_point {
        return Err(target_invalid(format!(
            "forced scan path must not be a link or reparse target: {}",
            path.display()
        )));
    }
    let canonical = canonical_forced_path_identity(path).ok_or_else(|| {
        target_invalid(format!(
            "forced scan path canonical identity unavailable before scan: {}",
            path.display()
        ))
    })?;
    if forced_path_identity_is_drive_root(&canonical) || broad_roots.contains(&canonical) {
        return Err(target_invalid(format!(
            "forced scan path is too broad after resolving path navigation and must identify a specific application remnant: {}",
            path.display()
        )));
    }
    Ok(())
}

fn forced_path_account_scope(path: &std::path::Path) -> wcleaner_core::AccountScope {
    let normalized = canonical_forced_path_identity(path)
        .unwrap_or_else(|| normalized_forced_path_identity(path));
    let machine_target = forced_machine_root_identities()
        .iter()
        .any(|root| normalized == *root || normalized.starts_with(&format!("{root}\\")));
    if machine_target {
        wcleaner_core::AccountScope::Machine
    } else {
        wcleaner_core::AccountScope::CurrentUser
    }
}

struct ForcedExactPathRoot {
    root: wcleaner_scanner::FileScanRoot,
    input_kind: &'static str,
    scan_root: PathBuf,
    executable_parent_inferred: bool,
}

fn forced_exact_path_scan_root(path: &std::path::Path) -> ForcedExactPathRoot {
    if path.is_dir() {
        return ForcedExactPathRoot {
            root: wcleaner_scanner::FileScanRoot {
                path: path.to_path_buf(),
                evidence: vec![wcleaner_core::OwnershipEvidence {
                    kind: wcleaner_core::EvidenceKind::InstallPath,
                    detail: "exact user-supplied forced-removal folder".into(),
                    confidence: wcleaner_core::Confidence::High,
                }],
                similar_name_only: false,
                shared_dependency: false,
            },
            input_kind: "folder",
            scan_root: path.to_path_buf(),
            executable_parent_inferred: false,
        };
    }

    let is_executable = path
        .extension()
        .is_some_and(|extension| extension.eq_ignore_ascii_case("exe"));
    if is_executable
        && let Some(parent) = wcleaner_scanner::forced::matching_executable_parent(path)
    {
        return ForcedExactPathRoot {
            scan_root: parent.clone(),
            root: wcleaner_scanner::FileScanRoot {
                path: parent,
                evidence: vec![wcleaner_core::OwnershipEvidence {
                    kind: wcleaner_core::EvidenceKind::InstallPath,
                    detail:
                        "exact user-supplied executable whose stem matches its containing folder"
                            .into(),
                    confidence: wcleaner_core::Confidence::Medium,
                }],
                similar_name_only: false,
                shared_dependency: false,
            },
            input_kind: "executable",
            executable_parent_inferred: true,
        };
    }

    ForcedExactPathRoot {
        root: wcleaner_scanner::FileScanRoot {
            path: path.to_path_buf(),
            evidence: vec![wcleaner_core::OwnershipEvidence {
                kind: wcleaner_core::EvidenceKind::InstallPath,
                detail: if is_executable {
                    "exact user-supplied forced-removal executable; containing folder was not inferred"
                        .into()
                } else {
                    "exact user-supplied forced-removal file".into()
                },
                confidence: wcleaner_core::Confidence::Low,
            }],
            similar_name_only: false,
            shared_dependency: false,
        },
        input_kind: if is_executable { "executable" } else { "file" },
        scan_root: path.to_path_buf(),
        executable_parent_inferred: false,
    }
}

struct ForcedExactPathTarget {
    root: wcleaner_scanner::FileScanRoot,
    input_kind: &'static str,
    scan_root: PathBuf,
    executable_parent_inferred: bool,
    account_scope: wcleaner_core::AccountScope,
}

fn resolve_forced_exact_path(path: &std::path::Path) -> anyhow::Result<ForcedExactPathTarget> {
    if !path.exists() {
        return Err(target_invalid(format!(
            "forced scan path does not exist: {}",
            path.display()
        )));
    }
    validate_forced_scan_path(path)?;
    let exact_root = forced_exact_path_scan_root(path);
    validate_forced_scan_path(&exact_root.scan_root)?;
    let account_scope = forced_path_account_scope(&exact_root.scan_root);
    Ok(ForcedExactPathTarget {
        root: exact_root.root,
        input_kind: exact_root.input_kind,
        scan_root: exact_root.scan_root,
        executable_parent_inferred: exact_root.executable_parent_inferred,
        account_scope,
    })
}

fn forced_name_part_equals(name: Option<&std::ffi::OsStr>, exact_name: &str) -> bool {
    name.is_some_and(|name| {
        name.to_string_lossy().to_lowercase() == exact_name.trim().to_lowercase()
    })
}

fn forced_path_corresponds_to_exact_name(path: &std::path::Path, exact_name: &str) -> bool {
    let file_name_matches = forced_name_part_equals(path.file_name(), exact_name);
    if path.is_dir() {
        return file_name_matches;
    }
    file_name_matches
        || forced_name_part_equals(path.file_stem(), exact_name)
        || path
            .parent()
            .is_some_and(|parent| forced_name_part_equals(parent.file_name(), exact_name))
}

fn forced_orphan_search_locations(custom_locations: &[PathBuf]) -> Vec<PathBuf> {
    let mut locations = Vec::new();
    let mut seen = std::collections::HashSet::new();
    let mut push = |path: PathBuf| {
        if seen.insert(wcleaner_core::normalize_path(&path.to_string_lossy())) {
            locations.push(path);
        }
    };
    for location in wcleaner_windows::default_profile_search_locations() {
        push(location);
    }
    for variable in ["ProgramFiles", "ProgramFiles(x86)"] {
        if let Some(value) = std::env::var_os(variable) {
            push(PathBuf::from(value));
        }
    }
    for location in custom_locations {
        push(location.clone());
    }
    locations
}

fn forced_filesystem_candidate_preview(
    candidates: &[wcleaner_scanner::forced::ForcedRemovalNameMatch],
) -> String {
    let mut preview = candidates
        .iter()
        .take(10)
        .map(|candidate| format!("{} ({:?})", candidate.path.display(), candidate.kind))
        .collect::<Vec<_>>()
        .join("; ");
    if candidates.len() > 10 {
        preview.push_str(&format!("; ... {} more", candidates.len() - 10));
    }
    preview
}

fn exact_install_matches<'a>(
    entries: &'a [wcleaner_core::InstallEntry],
    exact_name: &str,
    bitness: Option<wcleaner_core::RegistryView>,
) -> Vec<&'a wcleaner_core::InstallEntry> {
    entries
        .iter()
        .filter(|entry| {
            entry.display_name.eq_ignore_ascii_case(exact_name)
                && bitness
                    .as_ref()
                    .is_none_or(|view| entry.registry_view.as_ref() == Some(view))
        })
        .collect()
}

fn forced_name_suggestion_query(
    exact_name: &str,
) -> wcleaner_catalog_matching::InstalledProgramQuery {
    wcleaner_catalog_matching::InstalledProgramQuery {
        product_id: None,
        display_name: exact_name.trim().to_string(),
        version: None,
        locale: None,
        architecture: None,
    }
}

struct ForcedScanOptions<'a> {
    bitness: Option<wcleaner_core::RegistryView>,
    path: Option<PathBuf>,
    entries_override: Option<&'a [wcleaner_core::InstallEntry]>,
    intensity: wcleaner_core::ScanIntensity,
    max_depth: usize,
    max_entries: usize,
    exclusions: &'a [String],
    search_locations: &'a [PathBuf],
    cancel_requested: Option<std::sync::Arc<std::sync::atomic::AtomicBool>>,
}

struct ForcedScanOutcome {
    target_kind: &'static str,
    target_identity: serde_json::Value,
    account_scope: wcleaner_core::AccountScope,
    suggestion_query: Option<wcleaner_catalog_matching::InstalledProgramQuery>,
    suggestion_identity_source: &'static str,
    resolution: serde_json::Value,
    file_report: wcleaner_scanner::FileScanReport,
    registry_report: wcleaner_scanner::RegistryScanReport,
    automatic_cleanup_targets: Vec<wcleaner_core::CleanupTarget>,
}

fn scan_forced_removal_target(
    exact_name: Option<&str>,
    options: ForcedScanOptions<'_>,
) -> anyhow::Result<ForcedScanOutcome> {
    let ForcedScanOptions {
        bitness,
        path,
        entries_override,
        intensity,
        max_depth,
        max_entries,
        exclusions,
        search_locations,
        cancel_requested,
    } = options;
    if exact_name.is_none() && path.is_none() {
        return Err(target_invalid(
            "forced scan requires --exact-name, --path, or both as a cross-checked pair",
        ));
    }
    let mut registry_roots = Vec::new();
    let (
        target_kind,
        target_identity,
        account_scope,
        suggestion_query,
        suggestion_identity_source,
        file_roots,
        resolution,
    ) = if let Some(untrimmed_exact_name) = exact_name {
        wcleaner_scanner::forced::validate_forced_exact_name(untrimmed_exact_name)
            .map_err(target_invalid)?;
        let exact_name = untrimmed_exact_name.trim();
        let discovered_entries = if entries_override.is_none() {
            Some(wcleaner_windows::discover_desktop_installs()?)
        } else {
            None
        };
        let entries = entries_override
            .or(discovered_entries.as_deref())
            .expect("entries source selected");
        let unfiltered_matches = exact_install_matches(entries, exact_name, None);
        let matches = exact_install_matches(entries, exact_name, bitness.clone());
        if matches.len() > 1 {
            return Err(target_invalid(format!(
                "exact install name must resolve to exactly one entry, found {}",
                matches.len()
            )));
        }
        if matches.is_empty() {
            if !unfiltered_matches.is_empty() {
                return Err(target_invalid(format!(
                    "exact install name '{}' matches {} registered entries outside the selected registry view; review the registered identity instead of falling back to filesystem remnants",
                    exact_name,
                    unfiltered_matches.len()
                )));
            }
            if bitness.is_some() {
                return Err(target_invalid(
                    "exact unregistered forced-removal targets cannot apply --bitness because filesystem remnants do not carry registry-view evidence; omit --bitness, or use --path alone after review",
                ));
            }
        }
        if let Some(entry) = matches.first() {
            if let Some(path) = path.as_ref() {
                if !path.exists() {
                    return Err(target_invalid(format!(
                        "forced scan path does not exist: {}",
                        path.display()
                    )));
                }
                validate_forced_scan_path(path)?;
                let install_location = entry.install_location.as_deref().ok_or_else(|| {
                    target_invalid(format!(
                        "exact install '{}' has no install location for required path cross-check",
                        entry.display_name
                    ))
                })?;
                let expected =
                    normalized_forced_path_identity(std::path::Path::new(install_location));
                let actual = normalized_forced_path_identity(path);
                let containing_folder_matches = path.is_file()
                    && path
                        .extension()
                        .is_some_and(|extension| extension.eq_ignore_ascii_case("exe"))
                    && path
                        .parent()
                        .is_some_and(|parent| normalized_forced_path_identity(parent) == expected);
                if actual != expected && !containing_folder_matches {
                    return Err(target_invalid(format!(
                        "exact install path does not match inventory identity for '{}': expected {}, got {}",
                        entry.display_name,
                        install_location,
                        path.display()
                    )));
                }
            }
            registry_roots = wcleaner_windows::registry_scan_roots_for_install(entry);
            let (file_roots, _, _, skipped_search_locations) =
                file_scan_roots_with_custom_locations(entry, false, search_locations);
            (
                "registered-install",
                serde_json::json!({
                    "display_name": entry.display_name,
                    "stable_id": entry.stable_id,
                    "registry_view": entry.registry_view,
                }),
                entry.account_scope.clone(),
                Some(catalog_evidence::query_for_entry(entry)),
                "registered-inventory",
                file_roots,
                serde_json::json!({
                    "status": "resolved_registered_install",
                    "exact_name": exact_name,
                    "registered_candidate_count": 1,
                    "skipped_search_locations": skipped_search_locations,
                }),
            )
        } else if let Some(path) = path.as_ref() {
            let exact_path = resolve_forced_exact_path(path)?;
            if !forced_path_corresponds_to_exact_name(path, exact_name) {
                return Err(target_invalid(format!(
                    "exact name '{}' does not correspond to the supplied unregistered path '{}'; rerun with the intended exact folder/executable or use --path alone after review",
                    exact_name,
                    path.display()
                )));
            }
            (
                "exact-path",
                serde_json::json!({
                    "path": path,
                    "exact_name": exact_name,
                    "input_kind": exact_path.input_kind,
                    "scan_root": &exact_path.scan_root,
                    "executable_parent_inferred": exact_path.executable_parent_inferred,
                }),
                exact_path.account_scope,
                Some(forced_name_suggestion_query(exact_name)),
                "exact-name-cross-checked-path",
                vec![exact_path.root],
                serde_json::json!({
                    "status": "resolved_unregistered_exact_path",
                    "exact_name": exact_name,
                    "input_kind": exact_path.input_kind,
                    "executable_parent_inferred": exact_path.executable_parent_inferred,
                }),
            )
        } else {
            let locations = forced_orphan_search_locations(search_locations);
            let search =
                wcleaner_scanner::forced::exact_name_filesystem_matches(exact_name, &locations)
                    .map_err(target_invalid)?;
            if search.matches.len() != 1 {
                let message = if search.matches.is_empty() {
                    format!(
                        "exact forced-removal name '{exact_name}' did not match a registered install or a unique bounded filesystem remnant; use --path for a known remnant or --search-location to bound an additional first-level search location"
                    )
                } else {
                    format!(
                        "exact unregistered forced-removal name '{}' is ambiguous across {} filesystem candidates: {}; review the candidates and rerun with an exact --path",
                        exact_name,
                        search.matches.len(),
                        forced_filesystem_candidate_preview(&search.matches)
                    )
                };
                return Err(target_invalid(message));
            }
            let candidate = &search.matches[0];
            validate_forced_scan_path(&candidate.path)?;
            (
                "unregistered-exact-name",
                serde_json::json!({
                    "exact_name": exact_name,
                    "path": &candidate.path,
                    "match_kind": candidate.kind,
                }),
                forced_path_account_scope(&candidate.path),
                Some(forced_name_suggestion_query(exact_name)),
                "exact-unregistered-name",
                vec![candidate.root.clone()],
                serde_json::json!({
                    "status": "resolved_unregistered_filesystem_candidate",
                    "exact_name": exact_name,
                    "filesystem_candidate_count": 1,
                    "search_location_count": locations.len(),
                    "skipped_search_locations": &search.skipped_locations,
                }),
            )
        }
    } else {
        let path = path.expect("path-only forced target validated");
        let exact_path = resolve_forced_exact_path(&path)?;
        (
            "exact-path",
            serde_json::json!({
                "path": &path,
                "input_kind": exact_path.input_kind,
                "scan_root": &exact_path.scan_root,
                "executable_parent_inferred": exact_path.executable_parent_inferred,
            }),
            exact_path.account_scope,
            None,
            "path-only-no-display-name",
            vec![exact_path.root],
            serde_json::json!({
                "status": "resolved_exact_path",
                "input_kind": exact_path.input_kind,
                "executable_parent_inferred": exact_path.executable_parent_inferred,
            }),
        )
    };
    let file_report = wcleaner_scanner::scan_file_roots(&wcleaner_scanner::FileScanOptions {
        roots: file_roots,
        intensity: intensity.clone(),
        custom_exclusions: exclusions.to_vec(),
        max_depth,
        max_entries,
        cancel_after_entries: None,
        cancel_requested: cancel_requested.clone(),
    });
    let registry_report = if registry_roots.is_empty() {
        wcleaner_scanner::RegistryScanReport::default()
    } else {
        wcleaner_scanner::scan_registry_roots(
            &wcleaner_windows::WindowsRegistryProvider,
            &wcleaner_scanner::RegistryScanOptions {
                roots: registry_roots,
                intensity,
                custom_exclusions: exclusions.to_vec(),
                max_depth,
                max_entries,
                cancel_after_entries: None,
                cancel_requested,
            },
        )
    };
    let automatic_cleanup_targets =
        wcleaner_scanner::automatic_cleanup_targets(&file_report, &registry_report);
    Ok(ForcedScanOutcome {
        target_kind,
        target_identity,
        account_scope,
        suggestion_query,
        suggestion_identity_source,
        resolution,
        file_report,
        registry_report,
        automatic_cleanup_targets,
    })
}

fn resolve_vendor_batch_entries(
    entries: &[wcleaner_core::InstallEntry],
    stable_ids: &[String],
    forced_msi: bool,
    prefer_quiet: bool,
) -> anyhow::Result<Vec<wcleaner_core::InstallEntry>> {
    let mut by_stable_id =
        std::collections::HashMap::<&str, Vec<&wcleaner_core::InstallEntry>>::new();
    for entry in entries {
        by_stable_id
            .entry(entry.stable_id.as_str())
            .or_default()
            .push(entry);
    }
    let mut seen_stable_ids = std::collections::BTreeSet::new();
    let mut selected_entries = Vec::new();
    for stable_id in stable_ids {
        if !seen_stable_ids.insert(stable_id.clone()) {
            return Err(target_invalid(format!(
                "duplicate stable install ID in batch: {stable_id}"
            )));
        }
        let empty = Vec::new();
        let matches = by_stable_id.get(stable_id.as_str()).unwrap_or(&empty);
        if matches.len() != 1 {
            return Err(target_invalid(format!(
                "stable install ID must resolve to exactly one entry, found {}: {stable_id}",
                matches.len()
            )));
        }
        selected_entries.push((*matches[0]).clone());
    }
    if selected_entries
        .windows(2)
        .any(|pair| pair[0].account_scope != pair[1].account_scope)
    {
        return Err(target_invalid(
            "batch vendor uninstall entries must share one account scope",
        ));
    }
    for entry in &selected_entries {
        if forced_msi {
            wcleaner_windows::resolve_forced_msi_uninstall_invocation(entries, &entry.stable_id)
                .map_err(|error| anyhow::anyhow!(error.to_string()))?;
        } else {
            if prefer_quiet {
                wcleaner_windows::resolve_vendor_uninstall_invocation_preferring_quiet(
                    entries,
                    &entry.stable_id,
                )
            } else {
                wcleaner_windows::resolve_vendor_uninstall_invocation(entries, &entry.stable_id)
            }
            .map_err(|error| anyhow::anyhow!(error.to_string()))?;
        }
    }
    if selected_entries.is_empty() {
        return Err(target_invalid("at least one stable install ID is required"));
    }
    Ok(selected_entries)
}

fn failed_install_stable_ids(
    store: &wcleaner_storage::Store,
    operation_id: &str,
) -> anyhow::Result<Vec<String>> {
    Ok(store
        .all_operation_items(operation_id)?
        .iter()
        .filter(|item| item.state == "failed")
        .filter(|item| {
            // Exit 1602/1223 mean the user cancelled the vendor uninstaller UI;
            // retrying them interactively would just re-prompt the same refusal.
            let payload: serde_json::Value =
                serde_json::from_str(&item.payload_json).unwrap_or_default();
            let error = payload
                .get("error")
                .and_then(serde_json::Value::as_str)
                .unwrap_or("");
            let structured_outcome =
                vendor_payload_value(&payload, "outcome").and_then(serde_json::Value::as_str);
            let exit_code =
                vendor_payload_value(&payload, "exit_code").and_then(serde_json::Value::as_i64);
            !matches!(structured_outcome, Some("cancelled" | "unknown"))
                && !matches!(exit_code, Some(1602 | 1223))
                && !error.contains("exit code 1602")
                && !error.contains("exit code 1223")
        })
        .filter_map(|item| serde_json::from_str::<serde_json::Value>(&item.target_json).ok())
        .filter_map(|target| {
            target
                .get("InstallEntry")?
                .get("stable_id")?
                .as_str()
                .map(str::to_string)
        })
        .collect())
}

fn json_first_value<'a>(value: &'a serde_json::Value, key: &str) -> Option<&'a serde_json::Value> {
    match value {
        serde_json::Value::Object(map) => map.get(key).or_else(|| {
            map.values()
                .find_map(|nested| json_first_value(nested, key))
        }),
        serde_json::Value::Array(items) => items
            .iter()
            .find_map(|nested| json_first_value(nested, key)),
        _ => None,
    }
}

fn vendor_payload_value<'a>(
    payload: &'a serde_json::Value,
    key: &str,
) -> Option<&'a serde_json::Value> {
    payload
        .get("observed_failure")
        .and_then(|failure| failure.get(key))
        .or_else(|| json_first_value(payload, key))
}

fn vendor_item_outcome(item: &wcleaner_storage::OperationItemRecord) -> serde_json::Value {
    let target = serde_json::from_str::<serde_json::Value>(&item.target_json).unwrap_or_default();
    let stable_id = target
        .get("InstallEntry")
        .and_then(|install| install.get("stable_id"))
        .and_then(serde_json::Value::as_str)
        .unwrap_or("");
    let payload = serde_json::from_str::<serde_json::Value>(&item.payload_json).unwrap_or_default();
    let error = payload
        .get("error")
        .and_then(serde_json::Value::as_str)
        .unwrap_or("");
    let structured_outcome =
        vendor_payload_value(&payload, "outcome").and_then(serde_json::Value::as_str);
    let vendor_cancelled = structured_outcome == Some("cancelled")
        || error.contains("exit code 1602")
        || error.contains("exit code 1223");
    let outcome = if vendor_cancelled || item.state == "skipped" {
        "cancelled"
    } else {
        vendor_payload_value(&payload, "outcome")
            .and_then(serde_json::Value::as_str)
            .unwrap_or(item.state.as_str())
    };
    serde_json::json!({
        "item_key": item.item_key,
        "stable_id": stable_id,
        "state": item.state,
        "outcome": outcome,
        "exit_code": vendor_payload_value(&payload, "exit_code").cloned().unwrap_or(serde_json::Value::Null),
        "windows_installer": vendor_payload_value(&payload, "windows_installer").cloned().unwrap_or(serde_json::Value::Null),
        "windows_installer_error": vendor_payload_value(&payload, "windows_installer_error").cloned().unwrap_or(serde_json::Value::Null),
        "windows_installer_recovery": vendor_payload_value(&payload, "windows_installer_recovery").cloned().unwrap_or(serde_json::Value::Null),
        "error": if error.is_empty() { serde_json::Value::Null } else { serde_json::json!(error) },
    })
}

fn vendor_operation_item_outcomes(
    store: &wcleaner_storage::Store,
    operation_id: &str,
) -> anyhow::Result<Vec<serde_json::Value>> {
    Ok(store
        .all_operation_items(operation_id)?
        .iter()
        .map(vendor_item_outcome)
        .collect())
}

fn batch_pause_flag_path() -> std::path::PathBuf {
    std::env::var_os("LOCALAPPDATA")
        .map(std::path::PathBuf::from)
        .unwrap_or_else(std::env::temp_dir)
        .join("WCleaner")
        .join("batch-pause.requested")
}

fn batch_pause_requested() -> bool {
    batch_pause_flag_path().exists()
}

#[derive(Clone, Copy)]
struct VendorBatchOptions {
    forced_msi: bool,
    prefer_quiet: bool,
    interactive_fallback: bool,
    allow_restore_point_unavailable: bool,
    allow_unsigned_uninstaller: bool,
}

/// Build the target for one vendor uninstall. An uninstaller without a digital
/// signature needs explicit consent, which binds to the file's exact content.
fn vendor_uninstall_target(
    entry: &wcleaner_core::InstallEntry,
    prefer_quiet: bool,
    allow_unsigned_uninstaller: bool,
) -> anyhow::Result<wcleaner_core::CleanupTarget> {
    let entries = std::slice::from_ref(entry);
    let invocation = if prefer_quiet {
        wcleaner_windows::resolve_vendor_uninstall_invocation_preferring_quiet(
            entries,
            &entry.stable_id,
        )
    } else {
        wcleaner_windows::resolve_vendor_uninstall_invocation(entries, &entry.stable_id)
    }
    .map_err(|error| target_invalid(error.to_string()))?;
    let unsigned_sha256 = invocation.unsigned_sha256().map(str::to_owned);
    if unsigned_sha256.is_some() && !allow_unsigned_uninstaller {
        return Err(approval_required(format!(
            "the uninstaller for {} has no digital signature, so Windows cannot confirm who made it: {}; nothing was started. If you trust it, add --allow-unsigned-uninstaller",
            entry.display_name, invocation.program
        )));
    }
    Ok(wcleaner_core::install_entry_target_allowing_unsigned(
        entry,
        unsigned_sha256,
    ))
}

fn execute_vendor_uninstall_batch(
    entries: &[wcleaner_core::InstallEntry],
    stable_id: &[String],
    database: &std::path::Path,
    approve: bool,
    options: VendorBatchOptions,
) -> anyhow::Result<serde_json::Value> {
    let VendorBatchOptions {
        forced_msi,
        prefer_quiet,
        interactive_fallback,
        allow_restore_point_unavailable,
        allow_unsigned_uninstaller,
    } = options;
    if !approve {
        return Err(approval_required(
            "vendor uninstall execution requires --approve after reviewing the exact target",
        ));
    }
    let selected_entries =
        resolve_vendor_batch_entries(entries, stable_id, forced_msi, prefer_quiet)?;
    let Some(first_entry) = selected_entries.first() else {
        return Err(target_invalid("at least one stable install ID is required"));
    };
    if prefer_quiet && interactive_fallback {
        // The fallback can start a different program. Ask about it now, not
        // after the quiet batch has already run.
        for entry in &selected_entries {
            vendor_uninstall_target(entry, false, allow_unsigned_uninstaller)?;
        }
    }
    let user_sid = wcleaner_windows::current_user_sid()
        .ok_or_else(|| anyhow::anyhow!("current user SID unavailable"))?;
    let now = std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)?
        .as_secs();
    let plan = wcleaner_core::OperationPlan {
        id: format!(
            "cli-{}-{}",
            if forced_msi {
                "forced-msi-uninstall"
            } else if prefer_quiet {
                "vendor-quiet-uninstall"
            } else {
                "vendor-uninstall"
            },
            wcleaner_core::stable_hex_digest(
                format!("{}|{now}|{user_sid}", stable_id.join(";")).as_bytes()
            )
        ),
        module: wcleaner_core::Module::DesktopUninstall,
        account_scope: first_entry.account_scope.clone(),
        scan_intensity: Some(wcleaner_core::ScanIntensity::Safe),
        targets: selected_entries
            .iter()
            .map(|entry| {
                if forced_msi {
                    // Forced removal starts Windows Installer, not a vendor file.
                    Ok(wcleaner_core::install_entry_cleanup_target(entry))
                } else {
                    vendor_uninstall_target(entry, prefer_quiet, allow_unsigned_uninstaller)
                }
            })
            .collect::<anyhow::Result<Vec<_>>>()?,
        requested_by_sid: user_sid.clone(),
        created_epoch_seconds: now,
    };
    let approval = wcleaner_core::Approval {
        operation_id: plan.id.clone(),
        plan_fingerprint: plan.fingerprint(),
        account_scope: plan.account_scope.clone(),
        granted_by_sid: user_sid,
        expires_epoch_seconds: wcleaner_core::approval_expiration_epoch_seconds(
            now,
            plan.targets.len(),
        ),
    };
    let mut executor = connect_elevated_executor(&plan, &approval, now)?;
    let mut store = wcleaner_storage::Store::open(database)?;
    let cancellation = cli_cancellation_token()?;
    let mode = if forced_msi {
        wcleaner_engine::VendorUninstallMode::ForcedMsi
    } else if prefer_quiet {
        wcleaner_engine::VendorUninstallMode::PreferQuiet
    } else {
        wcleaner_engine::VendorUninstallMode::Interactive
    };
    let restore_point_policy = if allow_restore_point_unavailable {
        wcleaner_engine::RestorePointFallbackPolicy::AllowUnavailableExplicitly
    } else {
        wcleaner_engine::RestorePointFallbackPolicy::RequireVerifiedNew
    };
    let execution = wcleaner_engine::execute_vendor_uninstall_with_restore_preflight_pausable(
        &mut store,
        &plan,
        &approval,
        &mut executor,
        &mut || cancellation.load(std::sync::atomic::Ordering::Relaxed),
        &mut batch_pause_requested,
        now,
        wcleaner_engine::VendorUninstallExecutionOptions {
            mode,
            restore_point_fallback: restore_point_policy,
        },
    )
    .map_err(engine_execution_error)?;
    let restore_point = execution.restore_point;
    let report = execution.vendor;
    let mut fallback_output = serde_json::Value::Null;
    if prefer_quiet
        && interactive_fallback
        && report.failed_items > 0
        && !report.cancelled
        && !report.pending_restart
    {
        let failed_stable_ids = failed_install_stable_ids(&store, &plan.id)?;
        if !failed_stable_ids.is_empty() {
            let fallback = execute_vendor_uninstall_batch(
                entries,
                &failed_stable_ids,
                database,
                true,
                VendorBatchOptions {
                    forced_msi: false,
                    prefer_quiet: false,
                    interactive_fallback: false,
                    allow_restore_point_unavailable,
                    allow_unsigned_uninstaller,
                },
            )?;
            fallback_output = serde_json::json!({
                "attempted": true,
                "failed_stable_ids_retried": failed_stable_ids,
                "result": fallback,
                "note": "interactive fallback reruns failed vendor uninstallers without quiet flags; cancellation-like exit codes 1602/1223 are never retried",
            });
        }
    }
    let item_outcomes = vendor_operation_item_outcomes(&store, &plan.id)?;
    Ok(serde_json::json!({
        "restore_point": restore_point,
        "forced_msi": forced_msi,
        "prefer_quiet": prefer_quiet,
        "stable_ids": stable_id,
        "vendor": report,
        "items": item_outcomes,
        "interactive_fallback": fallback_output,
    }))
}

struct TraceCaptureRunOptions {
    log_id: String,
    display_name: String,
    artifact_root_override: Option<PathBuf>,
    post_install_capture_seconds: u64,
    scope_root: Option<PathBuf>,
    registry_scope: Vec<String>,
    broad_capture: bool,
    product_id: Option<String>,
    exclude_file_root: Vec<PathBuf>,
    exclude_registry_root: Vec<String>,
    exclude_process_name: Vec<String>,
    exclude_process_path: Vec<PathBuf>,
    include_process_path: Vec<PathBuf>,
    scope_process_pid: Option<u32>,
    scope_include_descendants: bool,
    scope_to_installer: bool,
    use_elevated_worker: bool,
    installer: Vec<String>,
}

fn write_capture_control_request(
    artifact_root: &std::path::Path,
    action: &str,
) -> anyhow::Result<()> {
    let artifact_root = std::fs::canonicalize(artifact_root).map_err(|error| {
        target_invalid(format!("capture artifact root cannot be resolved: {error}"))
    })?;
    if !artifact_root.is_dir() {
        return Err(target_invalid("capture artifact root is not a directory"));
    }
    let state_path =
        wcleaner_capture::capture_session_state_path(&artifact_root.join("capture.etl"));
    let state_bytes = std::fs::read(&state_path).map_err(|error| {
        target_invalid(format!(
            "capture session state is unavailable; the capture may not have started or may already be finalized: {error}"
        ))
    })?;
    let state: wcleaner_capture::CaptureSessionState = serde_json::from_slice(&state_bytes)
        .map_err(|error| target_invalid(format!("capture session state is malformed: {error}")))?;
    if state.schema_version != wcleaner_capture::CAPTURE_SESSION_STATE_SCHEMA_VERSION {
        return Err(target_invalid(format!(
            "capture session state schema {} is unsupported",
            state.schema_version
        )));
    }
    let valid_state = match action {
        "pause" => state.status == wcleaner_capture::CaptureSessionStatus::Active,
        "resume" => state.status == wcleaner_capture::CaptureSessionStatus::Paused,
        "cancel" => matches!(
            state.status,
            wcleaner_capture::CaptureSessionStatus::Active
                | wcleaner_capture::CaptureSessionStatus::Paused
        ),
        _ => return Err(target_invalid("unsupported capture control action")),
    };
    if !valid_state {
        return Err(blocked_by_state(format!(
            "cannot {action} capture while session state is {:?}",
            state.status
        )));
    }
    let control_path = artifact_root.join(wcleaner_capture::CAPTURE_CONTROL_FILE_NAME);
    if control_path.exists() {
        return Err(blocked_by_state(
            "a capture control request is already pending; wait for the capture owner to consume it",
        ));
    }
    atomic_write_file(&control_path, action).map_err(|error| {
        operational_trace_error(format!("capture control request write failed: {error}"))
    })?;
    print_operation_output(&serde_json::json!({
        "capture_control": action,
        "artifact_root": artifact_root,
        "session_name": state.session_name,
        "asynchronous": true,
        "note": "the capture owner polls this durable request while the installer runs; pause/resume/cancel is applied by that owner so ETL segment accounting and cancellation state remain exact",
    }))?;
    Ok(())
}

fn run_reconcile_capture(artifact_root: &std::path::Path) -> anyhow::Result<()> {
    let artifact_root = std::fs::canonicalize(artifact_root).map_err(|error| {
        target_invalid(format!("capture artifact root cannot be resolved: {error}"))
    })?;
    if !artifact_root.is_dir() {
        return Err(target_invalid("capture artifact root is not a directory"));
    }
    let state_path =
        wcleaner_capture::capture_session_state_path(&artifact_root.join("capture.etl"));
    let initial =
        wcleaner_capture::inspect_capture_session_state(&state_path).map_err(|error| {
            operational_trace_error(format!("capture recovery inspection failed: {error}"))
        })?;
    if initial == wcleaner_capture::CaptureSessionRecovery::InterruptedRequiresReconciliation {
        let state_bytes = std::fs::read(&state_path).map_err(|error| {
            target_invalid(format!("capture session state is unreadable: {error}"))
        })?;
        let state: wcleaner_capture::CaptureSessionState = serde_json::from_slice(&state_bytes)
            .map_err(|error| {
                target_invalid(format!("capture session state is malformed: {error}"))
            })?;
        if !state.session_name.starts_with("wcleaner-") {
            return Err(target_invalid(
                "interrupted capture journal does not name a WCleaner-generated session; refusing to reconcile arbitrary trace names",
            ));
        }
    }
    let recovery =
        wcleaner_capture::reconcile_interrupted_capture_session(&state_path).map_err(|error| {
            blocked_by_state(format!(
                "interrupted capture reconciliation failed: {error}"
            ))
        })?;
    print_operation_output(&serde_json::json!({
        "capture_reconcile": true,
        "artifact_root": artifact_root,
        "initial_recovery": initial,
        "recovery": recovery,
        "kernel_trace_stopped": initial == wcleaner_capture::CaptureSessionRecovery::InterruptedRequiresReconciliation
            && recovery == wcleaner_capture::CaptureSessionRecovery::CancelledDiscard,
        "artifacts_preserved": true,
        "successful_trace_archive": false,
    }))?;
    Ok(())
}

fn canonical_path_for_monitoring(path: &std::path::Path, label: &str) -> anyhow::Result<PathBuf> {
    let canonical = std::fs::canonicalize(path)
        .with_context(|| format!("{label} cannot be resolved: {}", path.display()))?;
    let text = canonical.display().to_string();
    let stripped = text.strip_prefix(r"\\?\").unwrap_or(&text);
    Ok(PathBuf::from(stripped))
}

fn path_has_reparse_ancestor(path: &std::path::Path) -> bool {
    let absolute = std::path::absolute(path).unwrap_or_else(|_| path.to_path_buf());
    absolute
        .ancestors()
        .any(wcleaner_windows::path_is_reparse_point)
}

fn is_capture_artifact_file_name(name: &str) -> bool {
    // Windows artifact names share one case-insensitive namespace. A differently
    // cased spelling is still the same file for creation/open purposes, so both
    // collision detection and exact cleanup must use the same normalized form.
    let normalized = name.to_ascii_lowercase();
    if matches!(
        normalized.as_str(),
        "capture.etl"
            | "capture.xml"
            | "capture.session-state.json"
            | "capture.session-state.json.lock"
            | "capture.providers.txt"
            | "capture-control.request"
            | "monitored-capture.json"
            | "monitored-capture.json.tmp"
    ) {
        return true;
    }
    normalized
        .strip_prefix("capture.segment-")
        .and_then(|rest| rest.strip_suffix(".etl"))
        .is_some_and(|digits| {
            !digits.is_empty() && digits.bytes().all(|byte| byte.is_ascii_digit())
        })
}

fn conflicting_capture_artifact_entries(
    artifact_root: &std::path::Path,
) -> anyhow::Result<Vec<String>> {
    let entries = std::fs::read_dir(artifact_root).with_context(|| {
        format!(
            "capture artifact root {} cannot be enumerated before capture",
            artifact_root.display()
        )
    })?;
    let mut conflicts = Vec::new();
    for entry in entries {
        let entry = entry.with_context(|| {
            format!(
                "capture artifact root {} entry enumeration failed before capture",
                artifact_root.display()
            )
        })?;
        let name = entry.file_name().to_string_lossy().to_string();
        if is_capture_artifact_file_name(&name) {
            conflicts.push(name);
        }
    }
    conflicts.sort();
    Ok(conflicts)
}

/// Remove only the exact artifacts WCleaner is known to create after a
/// successful capture has been normalized into the immutable trace library.
/// Never recursively delete the operator-selected root: installers or users
/// can place unrelated files there, and artifact-shaped directories are
/// evidence rather than disposable payload.
fn cleanup_successful_capture_artifacts(artifact_root: &std::path::Path) -> serde_json::Value {
    let mut removed_files = 0usize;
    let mut removal_errors = Vec::new();
    let mut preserved_entries = Vec::new();
    let mut preserved_entry_count = 0usize;
    match std::fs::read_dir(artifact_root) {
        Ok(entries) => {
            for entry in entries {
                let entry = match entry {
                    Ok(entry) => entry,
                    Err(error) => {
                        removal_errors
                            .push(format!("artifact root entry enumeration failed: {error}"));
                        continue;
                    }
                };
                let name = entry.file_name().to_string_lossy().to_string();
                if !is_capture_artifact_file_name(&name) {
                    preserved_entry_count += 1;
                    if preserved_entries.len() < 20 {
                        preserved_entries.push(name);
                    }
                    continue;
                }
                let path = entry.path();
                let is_directory = entry
                    .file_type()
                    .map(|file_type| file_type.is_dir())
                    .unwrap_or(true);
                if is_directory {
                    preserved_entry_count += 1;
                    if preserved_entries.len() < 20 {
                        preserved_entries.push(format!("{name}\\"));
                    }
                    continue;
                }
                match std::fs::remove_file(&path) {
                    Ok(()) => removed_files += 1,
                    Err(error) => removal_errors.push(format!("{name}: {error}")),
                }
            }
        }
        Err(error) => removal_errors.push(format!("artifact root enumeration failed: {error}")),
    }
    let root_removed = removal_errors.is_empty() && std::fs::remove_dir(artifact_root).is_ok();
    serde_json::json!({
        "removed_files": removed_files,
        "root_removed": root_removed,
        "complete": removal_errors.is_empty(),
        "errors": removal_errors,
        "preserved_entry_count": preserved_entry_count,
        "preserved_entries_sample": preserved_entries,
        "recursive_delete_used": false,
    })
}

fn validate_monitor_process_path_options(paths: &[PathBuf], flag: &str) -> anyhow::Result<()> {
    if paths.len() > 64 {
        return Err(target_invalid(format!(
            "{flag} accepts at most 64 exact process image paths"
        )));
    }
    for path in paths {
        let Some(text) = path.to_str() else {
            return Err(target_invalid(format!(
                "{flag} paths must be valid Unicode: {}",
                path.display()
            )));
        };
        if text.is_empty()
            || text.len() > 1024
            || !path.is_absolute()
            || text.chars().any(|character| {
                character.is_control() || matches!(character, '"' | '*' | '?' | '<' | '>' | '|')
            })
        {
            return Err(target_invalid(format!(
                "{flag} requires exact absolute process image paths without wildcards or control characters: {text}"
            )));
        }
    }
    Ok(())
}

fn execute_worker_monitored_capture(
    spec: wcleaner_core::MonitoredInstallerCaptureSpec,
) -> anyhow::Result<wcleaner_capture::MonitoredInstallerCaptureBundle> {
    if !spec.has_valid_shape() {
        return Err(target_invalid(
            "monitored installer capture specification is malformed",
        ));
    }
    let user_sid = wcleaner_windows::current_user_sid()
        .ok_or_else(|| anyhow::anyhow!("current user SID unavailable"))?;
    let now = std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)?
        .as_secs();
    let plan = wcleaner_core::OperationPlan {
        id: format!(
            "cli-monitored-installer-{}",
            wcleaner_core::stable_hex_digest(
                format!("{now}|{user_sid}|{}|{}", spec.program, spec.session_name).as_bytes()
            )
        ),
        module: wcleaner_core::Module::TracedPrograms,
        account_scope: wcleaner_core::AccountScope::Machine,
        scan_intensity: None,
        targets: vec![wcleaner_core::CleanupTarget::MonitoredInstallerCapture {
            spec: spec.clone(),
        }],
        requested_by_sid: user_sid.clone(),
        created_epoch_seconds: now,
    };
    let approval = wcleaner_core::Approval {
        operation_id: plan.id.clone(),
        plan_fingerprint: plan.fingerprint(),
        account_scope: plan.account_scope.clone(),
        granted_by_sid: user_sid,
        expires_epoch_seconds: wcleaner_core::approval_expiration_epoch_seconds(
            now,
            plan.targets.len(),
        ),
    };
    let operation = wcleaner_core::PrivilegedOperation::RunMonitoredInstallerCapture {
        operation_id: plan.id.clone(),
        spec: spec.clone(),
    };
    let request = wcleaner_core::PrivilegedRequest {
        plan: plan.clone(),
        approval: approval.clone(),
        operation,
        executing_user_sid: plan.requested_by_sid.clone(),
        now_epoch_seconds: now,
    };
    let mut session = wcleaner_windows::launch_authenticated_worker_session(&plan)
        .map_err(elevated_connect_failure)?;
    let response = session
        .send_request(&request)
        .map_err(|error| anyhow::anyhow!(error.to_string()))?;
    if response.get("status").and_then(serde_json::Value::as_str) != Some("completed") {
        let detail = response
            .get("detail")
            .and_then(serde_json::Value::as_str)
            .unwrap_or("elevated monitored capture failed without detail");
        if detail.contains("capture cancelled:") {
            return Err(operation_cancelled(format!(
                "elevated monitored capture cancelled before successful completion; partial artifacts may remain in {}: {detail}",
                spec.artifact_root
            )));
        }
        return Err(blocked_by_state(format!(
            "elevated monitored capture failed; artifacts may remain in {}: {detail}",
            spec.artifact_root
        )));
    }
    let handoff_path = PathBuf::from(&spec.artifact_root).join("monitored-capture.json");
    let metadata = std::fs::metadata(&handoff_path).with_context(|| {
        format!(
            "elevated capture completed without the expected handoff {}",
            handoff_path.display()
        )
    })?;
    if metadata.len() > 256 * 1024 * 1024 {
        return Err(blocked_by_state(format!(
            "elevated capture handoff exceeds the 256 MiB safety limit: {}",
            handoff_path.display()
        )));
    }
    let handoff_file = std::fs::File::open(&handoff_path).with_context(|| {
        format!(
            "failed to read elevated capture handoff {}",
            handoff_path.display()
        )
    })?;
    let reader = std::io::BufReader::new(std::io::Read::take(handoff_file, 256 * 1024 * 1024 + 1));
    let bundle: wcleaner_capture::MonitoredInstallerCaptureBundle = serde_json::from_reader(reader)
        .map_err(|error| {
            operational_trace_error(format!("elevated capture handoff is malformed: {error}"))
        })?;
    if bundle.schema_version != wcleaner_capture::MONITORED_INSTALLER_CAPTURE_BUNDLE_SCHEMA_VERSION
    {
        return Err(operational_trace_error(format!(
            "elevated capture handoff schema {} is unsupported",
            bundle.schema_version
        )));
    }
    Ok(bundle)
}

fn run_trace_capture(options: TraceCaptureRunOptions) -> anyhow::Result<()> {
    let TraceCaptureRunOptions {
        log_id,
        display_name,
        artifact_root_override,
        post_install_capture_seconds,
        scope_root,
        registry_scope,
        broad_capture,
        product_id,
        exclude_file_root,
        exclude_registry_root,
        exclude_process_name,
        exclude_process_path,
        include_process_path,
        scope_process_pid,
        scope_include_descendants,
        scope_to_installer,
        use_elevated_worker,
        installer,
    } = options;
    wcleaner_trace_library::validate_log_id(&log_id)
        .map_err(|error| target_invalid(format!("invalid trace log id: {error}")))?;
    let library_root = default_trace_library_root();
    let library = wcleaner_trace_library::TraceLibrary::new(&library_root);
    if library
        .list()
        .map_err(|error| anyhow::anyhow!(error.to_string()))?
        .iter()
        .any(|existing| existing.log_id == log_id)
    {
        return Err(target_invalid(format!(
            "trace log id {log_id} already exists in the library; logs are immutable, choose a fresh id"
        )));
    }
    if scope_to_installer && scope_process_pid.is_some() {
        return Err(target_invalid(
            "--scope-to-installer and --scope-process-pid are mutually exclusive",
        ));
    }
    if broad_capture {
        if scope_root.is_some() || !registry_scope.is_empty() {
            return Err(target_invalid(
                "--broad-capture is mutually exclusive with --scope-root and --registry-scope",
            ));
        }
        if !scope_to_installer {
            return Err(target_invalid(
                "--broad-capture requires --scope-to-installer so records are restricted to the installer process tree",
            ));
        }
    } else if scope_root.is_none() {
        return Err(target_invalid(
            "--scope-root is required unless --broad-capture is enabled",
        ));
    }
    if registry_scope.len() > 1 {
        return Err(target_invalid(
            "multiple --registry-scope roots are not yet converted atomically; use --broad-capture for installer-wide monitoring or one explicit root",
        ));
    }

    if post_install_capture_seconds > 3600 {
        return Err(target_invalid(
            "--post-install-capture-seconds must be at most 3600 seconds",
        ));
    }
    validate_monitor_process_path_options(&exclude_process_path, "--exclude-process-path")?;
    validate_monitor_process_path_options(&include_process_path, "--include-process-path")?;
    if !include_process_path.is_empty() && scope_process_pid.is_none() && !scope_to_installer {
        return Err(target_invalid(
            "--include-process-path requires --scope-to-installer or --scope-process-pid because additive process monitoring needs a primary process scope",
        ));
    }

    let program = installer
        .first()
        .ok_or_else(|| target_invalid("installer command is required"))?;
    let canonical_program =
        canonical_path_for_monitoring(std::path::Path::new(program), "monitored installer path")?;
    if !canonical_program.is_file() {
        return Err(target_invalid("monitored installer path is not a file"));
    }
    let program_sha256 = wcleaner_core::sha256_file_hex(&canonical_program)
        .ok_or_else(|| target_invalid("monitored installer hash could not be read"))?;

    let elevation = wcleaner_windows::current_process_is_elevated();
    let use_worker = use_elevated_worker || elevation == Some(false);
    if elevation.is_none() && !use_worker {
        return Err(operational_trace_error(
            "could not determine process elevation before starting kernel ETW capture",
        ));
    }

    let unique = std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .map(|duration| duration.as_millis())
        .unwrap_or_default();
    let artifact_root = artifact_root_override.unwrap_or_else(|| {
        std::env::temp_dir().join(format!("wc-capture-{}-{unique}", std::process::id()))
    });
    if path_has_reparse_ancestor(&artifact_root) {
        return Err(target_invalid(format!(
            "capture artifact root {} or one of its ancestors is a reparse point; choose a real local directory",
            artifact_root.display()
        )));
    }
    std::fs::create_dir_all(&artifact_root).with_context(|| {
        format!(
            "failed to create capture artifact root {}",
            artifact_root.display()
        )
    })?;
    let artifact_root = canonical_path_for_monitoring(&artifact_root, "capture artifact root")?;
    let artifact_conflicts = conflicting_capture_artifact_entries(&artifact_root)?;
    if !artifact_conflicts.is_empty() {
        return Err(target_invalid(format!(
            "capture artifact root already contains artifact-reserved entries {}; choose a fresh directory or reconcile/remove prior capture artifacts explicitly",
            artifact_conflicts.join(", ")
        )));
    }
    let session_name = format!("wcleaner-{}-{unique}", std::process::id());
    let exclusions = wcleaner_capture::CaptureRecordExclusions {
        file_roots: exclude_file_root.clone(),
        registry_roots: exclude_registry_root.clone(),
        process_image_paths: exclude_process_path.clone(),
        process_image_names: exclude_process_name.clone(),
    };
    let process_options = wcleaner_capture::CaptureRecordProcessOptions {
        include_image_paths: include_process_path.clone(),
    };

    let bundle = if use_worker {
        let spec = wcleaner_core::MonitoredInstallerCaptureSpec {
            program: canonical_program.display().to_string(),
            program_sha256,
            arguments: installer[1..].to_vec(),
            artifact_root: artifact_root.display().to_string(),
            session_name,
            broad_capture,
            scope_root: scope_root.as_ref().map(|path| path.display().to_string()),
            registry_scope: registry_scope.first().cloned(),
            exclude_file_root: exclude_file_root
                .iter()
                .map(|path| path.display().to_string())
                .collect(),
            exclude_registry_root: exclude_registry_root.clone(),
            exclude_process_name: exclude_process_name.clone(),
            exclude_process_path: exclude_process_path
                .iter()
                .map(|path| path.to_string_lossy().into_owned())
                .collect(),
            include_process_path: include_process_path
                .iter()
                .map(|path| path.to_string_lossy().into_owned())
                .collect(),
            scope_process_pid,
            scope_to_installer,
            include_descendants: scope_include_descendants,
            post_install_capture_seconds,
        };
        execute_worker_monitored_capture(spec)?
    } else {
        let capture_request = wcleaner_capture::MonitoredInstallerCaptureRequest {
            program: canonical_program,
            expected_program_sha256: Some(program_sha256.clone()),
            arguments: installer[1..].to_vec(),
            artifact_root: artifact_root.clone(),
            session_name,
            broad_capture,
            scope_root: scope_root.clone(),
            registry_scope: registry_scope.first().cloned(),
            exclusions: exclusions.clone(),
            process_options: process_options.clone(),
            scope_process_pid,
            scope_to_installer,
            include_descendants: scope_include_descendants,
            post_install_capture_seconds,
        };
        wcleaner_capture::capture_monitored_installer(&capture_request).map_err(|error| {
            if matches!(error, wcleaner_capture::CaptureError::Cancelled(_)) {
                operation_cancelled(format!(
                    "capture cancelled before successful completion; partial artifacts may remain in {} for inspection: {error}",
                    artifact_root.display()
                ))
            } else {
                blocked_by_state(format!(
                    "capture failed (journal stays interrupted for inspection if artifacts exist in {}): {error}",
                    artifact_root.display()
                ))
            }
        })?
    };

    let conversion = bundle.conversion;
    let scope_report = conversion.process_scope;
    let process_inclusion_report = conversion.process_inclusions;
    let unresolved_file_mutations = conversion.unresolved_file_mutation_events;
    let unresolved_registry_mutations = conversion.unresolved_registry_mutation_events;
    let records = conversion.records;
    let hashed_records = bundle.hashed_file_records;
    let path_scopes = capture_path_scope_mappings();
    let (trace_records, mut conversion_notes, skipped_unscoped) = convert_captured_records(
        &records,
        scope_root.as_deref(),
        bundle.installer_process_id,
        broad_capture,
        &path_scopes,
    );
    if unresolved_file_mutations > 0 {
        conversion_notes.push(format!(
            "{unresolved_file_mutations} file mutation event(s) had no conservative path correlation or unmapped kernel device paths; scoped file recall may be incomplete even when kernel completeness is complete"
        ));
    }
    if unresolved_registry_mutations > 0 {
        conversion_notes.push(format!(
            "{unresolved_registry_mutations} registry mutation event(s) carried no key name (pre-opened keys); scoped recall may be incomplete even when kernel completeness is complete"
        ));
    }
    if bundle.paused_events_excluded > 0 {
        conversion_notes.push(format!(
            "capture was paused: {} event(s) excluded inside the monitoring gap; absence of a record is not evidence of absence",
            bundle.paused_events_excluded
        ));
    }
    if use_worker {
        conversion_notes.push(
            "capture executed through the authenticated elevated worker; handoff records were revalidated as untrusted data".to_string(),
        );
    }
    let completeness = capture_completeness_to_trace(&bundle.completeness);
    let now = std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .map(|duration| duration.as_secs())
        .unwrap_or_default();
    let capture = wcleaner_tracing::TraceCapture {
        schema_version: wcleaner_tracing::TRACE_SCHEMA_VERSION,
        trace_id: format!("trace-{log_id}"),
        architecture: wcleaner_tracing::TraceArchitecture::X64,
        os: wcleaner_tracing::TraceOs {
            product: "Windows".to_string(),
            version: "10.0".to_string(),
            build: 0,
        },
        completeness,
        path_scopes,
        user_sid: wcleaner_windows::current_user_sid(),
        records: trace_records,
    };
    let normalized = wcleaner_tracing::normalize_trace(&capture).map_err(|error| {
        operational_trace_error(format!("captured trace failed normalization: {error}"))
    })?;
    let log = wcleaner_trace_library::TraceLog {
        schema_version: wcleaner_trace_library::TRACE_LOG_SCHEMA_VERSION,
        log_id: log_id.clone(),
        display_name: display_name.clone(),
        product_id,
        version: None,
        created_epoch_seconds: now,
        icon: None,
        normalized_trace: normalized,
    };
    let summary = library
        .install_log(&log)
        .map_err(|error| operational_trace_error(format!("trace log install failed: {error}")))?;
    let artifact_cleanup = cleanup_successful_capture_artifacts(&artifact_root);
    println!(
        "{}",
        serde_json::to_string_pretty(&serde_json::json!({
            "installed_log_id": summary.log_id,
            "record_count": summary.record_count,
            "automatic_records": summary.automatic_records,
            "review_records": summary.review_records,
            "blocked_records": summary.blocked_records,
            "capture_completeness": bundle.completeness,
            "capture_events": bundle.capture_events,
            "paused_events_excluded": bundle.paused_events_excluded,
            "process_scope": scope_report,
            "process_inclusions": process_inclusion_report,
            "hashed_file_records": hashed_records,
            "skipped_unscoped_records": skipped_unscoped,
            "conversion_notes": conversion_notes,
            "artifact_cleanup": artifact_cleanup,
            "installer_exit_code": bundle.installer_exit_code,
            "post_install_capture_seconds": post_install_capture_seconds,
            "elevated_worker": use_worker,
            "next_step": format!("review with: wcleaner-cli trace plan-uninstall --log-id {log_id}"),
        }))?
    );
    Ok(())
}

fn tool_launch_spec(
    id: String,
    check_disk_volume: Option<String>,
    check_disk_mode: CheckDiskModeArg,
) -> wcleaner_core::windows_tools::WindowsToolLaunchSpec {
    wcleaner_core::windows_tools::WindowsToolLaunchSpec {
        tool_id: id,
        check_disk_volume,
        check_disk_mode: check_disk_mode.into(),
    }
}

fn custom_windows_tools_store_path() -> anyhow::Result<PathBuf> {
    wcleaner_core::windows_tools::custom_windows_tools_path()
        .ok_or_else(|| anyhow::anyhow!("LOCALAPPDATA is unavailable for the custom tools store"))
}

type CustomWindowsToolsResult =
    anyhow::Result<Vec<wcleaner_core::windows_tools::CustomWindowsTool>>;

fn lock_custom_windows_tools() -> anyhow::Result<std::fs::File> {
    // A separate lock survives atomic replacement of the JSON document.
    let path = custom_windows_tools_store_path()?;
    if let Some(parent) = path.parent().filter(|p| !p.as_os_str().is_empty()) {
        std::fs::create_dir_all(parent)?;
    }
    let lock = std::fs::File::options()
        .create(true)
        .truncate(false)
        .read(true)
        .write(true)
        .open(path.with_added_extension("lock"))?;
    lock.lock()?;
    Ok(lock)
}

fn load_custom_windows_tools_strict() -> CustomWindowsToolsResult {
    let path = custom_windows_tools_store_path()?;
    wcleaner_core::windows_tools::load_custom_windows_tools(&path)
        .map_err(|error| anyhow::anyhow!(error))
}

fn save_custom_windows_tools_strict(
    tools: &[wcleaner_core::windows_tools::CustomWindowsTool],
) -> anyhow::Result<PathBuf> {
    let path = custom_windows_tools_store_path()?;
    wcleaner_core::windows_tools::save_custom_windows_tools(&path, tools)
        .map_err(|error| anyhow::anyhow!(error))?;
    Ok(path)
}

fn map_windows_tool_launch_error(
    error: wcleaner_engine::windows_tools::WindowsToolLaunchError,
) -> anyhow::Error {
    use wcleaner_engine::windows_tools::WindowsToolLaunchError;
    match error {
        WindowsToolLaunchError::UnknownId => target_invalid("unknown Windows tool id"),
        WindowsToolLaunchError::InvalidOptions(message) => target_invalid(message),
        WindowsToolLaunchError::Unavailable(message) => blocked_by_state(message),
        WindowsToolLaunchError::ConfirmationRequired(message) => approval_required(message),
        WindowsToolLaunchError::ElevatedIpc(wcleaner_windows::ElevatedIpcError::Launch(
            wcleaner_windows::ElevatedLaunchError::Cancelled,
        )) => operation_cancelled("elevated helper launch was cancelled; no Windows tool started"),
        other => anyhow::anyhow!(other.to_string()),
    }
}

fn repair_result_for_probe(
    invocation: &wcleaner_core::windows_tools::WindowsToolLaunchInvocation,
) -> String {
    if invocation.repair_capable {
        "not_evaluated_launch_is_not_repair_completion".into()
    } else {
        "not_applicable_no_repair_semantics".into()
    }
}

fn probe_windows_tools_for_matrix(
    inventory_statuses: &[wcleaner_windows::WindowsToolStatus],
    probe_tool_ids: Vec<String>,
    confirm_state_change: bool,
    check_disk_volume: Option<String>,
    check_disk_mode: CheckDiskModeArg,
    database: &std::path::Path,
) -> anyhow::Result<Vec<wcleaner_core::windows_tools::WindowsToolProbeRecord>> {
    let mut unique_ids = Vec::new();
    for id in probe_tool_ids {
        if !unique_ids.contains(&id) {
            unique_ids.push(id);
        }
    }
    let builtin_statuses = inventory_statuses
        .iter()
        .filter(|status| {
            status.spec.origin == wcleaner_core::windows_tools::WindowsToolOrigin::Builtin
        })
        .cloned()
        .collect::<Vec<_>>();
    let mut prepared = Vec::new();
    for id in unique_ids {
        let launch_spec = if id == "check-disk" {
            tool_launch_spec(id.clone(), check_disk_volume.clone(), check_disk_mode)
        } else {
            tool_launch_spec(id.clone(), None, CheckDiskModeArg::ReadOnly)
        };
        let normalized =
            wcleaner_core::windows_tools::normalize_windows_tool_launch_spec(&launch_spec)
                .map_err(target_invalid)?;
        let Some(status) = builtin_statuses
            .iter()
            .find(|status| status.spec.id == id)
            .cloned()
        else {
            return Err(target_invalid(
                "matrix probe id is not in the reference catalog",
            ));
        };
        let invocation =
            wcleaner_core::windows_tools::resolve_windows_tool_launch(&status.spec, &normalized)
                .map_err(target_invalid)?;
        prepared.push((normalized, status, invocation));
    }

    // Validate every requested probe before opening the history database or
    // starting any process. An invalid later probe must not leave a partial
    // matrix whose earlier tools already ran.
    let mut store = wcleaner_storage::Store::open(database)?;
    let mut records = Vec::new();
    for (normalized, status, invocation) in prepared {
        let repair_result = repair_result_for_probe(&invocation);
        if !status.available {
            records.push(wcleaner_core::windows_tools::WindowsToolProbeRecord {
                invocation,
                launch_result: "skipped_unavailable".into(),
                detail: status.availability_detail,
                process_id: None,
                elevation_brokered: false,
                repair_result,
            });
            continue;
        }
        if invocation.confirmation_required && !confirm_state_change {
            records.push(wcleaner_core::windows_tools::WindowsToolProbeRecord {
                invocation,
                launch_result: "skipped_confirmation_required".into(),
                detail:
                    "probe was requested but explicit state-change confirmation was not supplied"
                        .into(),
                process_id: None,
                elevation_brokered: false,
                repair_result,
            });
            continue;
        }
        match wcleaner_engine::windows_tools::launch_windows_tool(
            &normalized,
            &status,
            confirm_state_change,
            Some(&mut store),
        ) {
            Ok(outcome) => records.push(wcleaner_core::windows_tools::WindowsToolProbeRecord {
                invocation,
                launch_result: outcome.launch_result,
                detail: match outcome.history_error {
                    Some(error) => format!("{}; history recording failed: {error}", outcome.detail),
                    None => outcome.detail,
                },
                process_id: outcome.process_id,
                elevation_brokered: outcome.elevation_brokered,
                repair_result: outcome.repair_result,
            }),
            Err(error) => {
                let launch_result = match &error {
                    wcleaner_engine::windows_tools::WindowsToolLaunchError::ElevatedIpc(
                        wcleaner_windows::ElevatedIpcError::Launch(
                            wcleaner_windows::ElevatedLaunchError::Cancelled,
                        ),
                    ) => "cancelled_before_process_start",
                    wcleaner_engine::windows_tools::WindowsToolLaunchError::ElevatedIpc(_)
                    | wcleaner_engine::windows_tools::WindowsToolLaunchError::Worker(_) => {
                        "elevated_helper_failed"
                    }
                    wcleaner_engine::windows_tools::WindowsToolLaunchError::ConfirmationRequired(_) => {
                        "skipped_confirmation_required"
                    }
                    wcleaner_engine::windows_tools::WindowsToolLaunchError::Unavailable(_) => {
                        "skipped_unavailable"
                    }
                    wcleaner_engine::windows_tools::WindowsToolLaunchError::HistoryBeforeLaunch(_) => {
                        "skipped_history_unavailable"
                    }
                    wcleaner_engine::windows_tools::WindowsToolLaunchError::Preparation(_) => {
                        "skipped_preparation_failed"
                    }
                    wcleaner_engine::windows_tools::WindowsToolLaunchError::ProcessStart(_) => {
                        "process_start_failed"
                    }
                    wcleaner_engine::windows_tools::WindowsToolLaunchError::Inventory(_)
                    | wcleaner_engine::windows_tools::WindowsToolLaunchError::UnknownId
                    | wcleaner_engine::windows_tools::WindowsToolLaunchError::InvalidOptions(_) => {
                        "skipped_validation_failed"
                    }
                };
                records.push(wcleaner_core::windows_tools::WindowsToolProbeRecord {
                    invocation,
                    launch_result: launch_result.into(),
                    detail: error.to_string(),
                    process_id: None,
                    elevation_brokered: matches!(
                        error,
                        wcleaner_engine::windows_tools::WindowsToolLaunchError::ElevatedIpc(_)
                            | wcleaner_engine::windows_tools::WindowsToolLaunchError::Worker(_)
                    ) && !matches!(
                        error,
                        wcleaner_engine::windows_tools::WindowsToolLaunchError::ElevatedIpc(
                            wcleaner_windows::ElevatedIpcError::Launch(
                                wcleaner_windows::ElevatedLaunchError::Cancelled
                            )
                        )
                    ),
                    repair_result,
                });
            }
        }
    }
    Ok(records)
}

fn matrix_path_identity(path: &std::path::Path) -> std::io::Result<PathBuf> {
    // Resolve junctions even when the output or database has yet to be created.
    let absolute = std::path::absolute(path)?;
    for ancestor in absolute.ancestors() {
        match ancestor.canonicalize() {
            Ok(resolved) if ancestor == absolute => return Ok(resolved),
            Ok(resolved) => return Ok(resolved.join(absolute.strip_prefix(ancestor).unwrap())),
            Err(error) if error.kind() == std::io::ErrorKind::NotFound => continue,
            Err(error) => return Err(error),
        }
    }
    Ok(absolute)
}

fn run_tools_command(command: ToolsCommand) -> anyhow::Result<()> {
    match command {
        ToolsCommand::Matrix {
            output,
            probe_tool_ids,
            probe_all,
            confirm_state_change,
            database,
            check_disk_volume,
            check_disk_mode,
        } => {
            if output.is_dir() {
                return Err(target_invalid(format!(
                    "matrix output {} is a directory",
                    output.display()
                )));
            }
            if let Some(parent) = output.parent()
                && !parent.as_os_str().is_empty()
                && !parent.is_dir()
            {
                return Err(target_invalid(format!(
                    "matrix output parent {} does not exist",
                    parent.display()
                )));
            }
            let probe_tool_ids = if probe_all {
                wcleaner_windows::windows_tools_catalog()
                    .into_iter()
                    .map(|tool| tool.id)
                    .collect()
            } else {
                probe_tool_ids
            };
            let check_disk_options_requested =
                check_disk_volume.is_some() || check_disk_mode != CheckDiskModeArg::ReadOnly;
            if check_disk_options_requested && !probe_tool_ids.iter().any(|id| id == "check-disk") {
                return Err(target_invalid(
                    "matrix Check Disk volume/mode options require check-disk to be among the probed tools",
                ));
            }
            // New inventory exports can be created without resolving a share's
            // restricted ancestors. Commit without replacement in that case.
            let create_only = probe_tool_ids.is_empty() && !output.try_exists()?;
            let identities = matrix_path_identity(&output).and_then(|destination| {
                matrix_path_identity(&database).map(|history| (destination, history))
            });
            let (destination, history) = match identities {
                Ok(paths) => paths,
                Err(error)
                    if create_only && error.kind() == std::io::ErrorKind::PermissionDenied =>
                {
                    (
                        std::path::absolute(&output)?,
                        std::path::absolute(&database)?,
                    )
                }
                Err(error) => return Err(error.into()),
            };
            if destination.to_string_lossy().to_uppercase()
                == history.to_string_lossy().to_uppercase()
            {
                return Err(target_invalid(
                    "matrix output must differ from the history database",
                ));
            }
            // Capture the inventory once, before any side effects. A concurrent
            // custom-store edit must not discard evidence after a probe starts.
            let inventory =
                wcleaner_windows::windows_tools_status().map_err(|error| anyhow::anyhow!(error))?;
            let parent = output
                .parent()
                .filter(|p| !p.as_os_str().is_empty())
                .unwrap_or_else(|| std::path::Path::new("."));
            let mut export = tempfile::NamedTempFile::new_in(parent)?;
            let probe_records = if probe_tool_ids.is_empty() {
                Vec::new()
            } else {
                probe_windows_tools_for_matrix(
                    &inventory,
                    probe_tool_ids,
                    confirm_state_change,
                    check_disk_volume,
                    check_disk_mode,
                    &database,
                )?
            };
            let matrix = wcleaner_windows::windows_tools_platform_matrix_with_probe_records(
                &inventory,
                &probe_records,
            );
            serde_json::to_writer_pretty(&mut export, &matrix)?;
            export.as_file().sync_all()?;
            if create_only {
                export.persist_noclobber(&output)
            } else {
                export.persist(&output)
            }
            .with_context(|| format!("failed to write {}", output.display()))?;
            let summary = matrix
                .get("summary")
                .and_then(serde_json::Value::as_object)
                .cloned()
                .unwrap_or_default();
            println!(
                "{}",
                serde_json::to_string_pretty(&serde_json::json!({
                    "status": "exported",
                    "output": output.display().to_string(),
                    "tool_count": summary.get("tool_count"),
                    "available": summary.get("available"),
                    "unavailable": summary.get("unavailable"),
                    "launch_probe_records": summary.get("launch_probe_records"),
                    "launch_probes_attempted": summary.get("launch_probes_attempted"),
                    "launch_probe_successes": summary.get("launch_probe_successes"),
                    "launch_probe_failures": summary.get("launch_probe_failures"),
                    "repair_completions": summary.get("repair_completions"),
                }))?
            );
        }
        ToolsCommand::List { match_patterns } => {
            let compiled_patterns = CompiledWildcardPatterns::new(&match_patterns);
            let tools = wcleaner_windows::windows_tools_status()
                .map_err(|error| anyhow::anyhow!(error))?
                .into_iter()
                .filter(|tool| {
                    compiled_patterns.is_empty()
                        || compiled_patterns.matches_any(&tool.spec.name)
                        || compiled_patterns.matches_any(&tool.spec.id)
                })
                .collect::<Vec<_>>();
            println!("{}", serde_json::to_string_pretty(&tools)?);
        }
        ToolsCommand::Inspect { id } => {
            let status = wcleaner_windows::windows_tools_status()
                .map_err(|error| anyhow::anyhow!(error))?
                .into_iter()
                .find(|tool| tool.spec.id == id)
                .ok_or_else(|| target_invalid("unknown Windows tool id"))?;
            let default_invocation = wcleaner_core::windows_tools::resolve_windows_tool_launch(
                &status.spec,
                &wcleaner_core::windows_tools::WindowsToolLaunchSpec::for_tool(
                    status.spec.id.clone(),
                ),
            )
            .map_err(target_invalid)?;
            println!(
                "{}",
                serde_json::to_string_pretty(&serde_json::json!({
                    "tool": status,
                    "default_invocation": default_invocation,
                    "platform": wcleaner_windows::windows_tools_host_platform(),
                    "launch_vs_completion": "process launch is never repair, cleanup, scan, restoration, or custom-tool completion",
                }))?
            );
        }
        ToolsCommand::Launch {
            id,
            confirm_state_change,
            dry_run,
            database,
            check_disk_volume,
            check_disk_mode,
        } => {
            let launch_spec = tool_launch_spec(id, check_disk_volume, check_disk_mode);
            if dry_run {
                let normalized =
                    wcleaner_core::windows_tools::normalize_windows_tool_launch_spec(&launch_spec)
                        .map_err(target_invalid)?;
                let tools = wcleaner_windows::windows_tools_status()
                    .map_err(|error| anyhow::anyhow!(error))?;
                let status = tools
                    .iter()
                    .find(|tool| tool.spec.id == normalized.tool_id)
                    .cloned()
                    .ok_or_else(|| target_invalid("unknown Windows tool id"))?;
                let invocation = wcleaner_core::windows_tools::resolve_windows_tool_launch(
                    &status.spec,
                    &normalized,
                )
                .map_err(target_invalid)?;
                println!(
                    "{}",
                    serde_json::to_string_pretty(&serde_json::json!({
                        "dry_run": true,
                        "tool": status,
                        "invocation": invocation,
                        "launch_would_be_brokered": status.available && invocation.requires_elevation,
                        "note": "no process was started; process launch would not prove repair or completion",
                    }))?
                );
                return Ok(());
            }
            let reviewed = wcleaner_engine::windows_tools::validate_windows_tool_launch(
                &launch_spec,
                confirm_state_change,
            )
            .map_err(map_windows_tool_launch_error)?;
            let mut store = wcleaner_storage::Store::open(&database)?;
            let outcome = wcleaner_engine::windows_tools::launch_windows_tool(
                &launch_spec,
                &reviewed,
                confirm_state_change,
                Some(&mut store),
            )
            .map_err(map_windows_tool_launch_error)?;
            println!("{}", serde_json::to_string_pretty(&outcome)?);
        }
        ToolsCommand::Add {
            id,
            name,
            program,
            arguments,
            read_only,
            description,
        } => {
            let tool = wcleaner_core::windows_tools::CustomWindowsTool {
                id,
                name,
                program,
                arguments,
                changes_system_state: !read_only,
                description: description.unwrap_or_default(),
            };
            wcleaner_core::windows_tools::validate_custom_windows_tool(&tool)
                .map_err(target_invalid)?;
            if let Some(rejection) =
                wcleaner_windows::custom_windows_tool_elevation_rejection(&tool.program)
            {
                return Err(target_invalid(rejection));
            }
            let _lock = lock_custom_windows_tools()?;
            let mut tools = load_custom_windows_tools_strict()?;
            tools.push(tool.clone());
            wcleaner_core::windows_tools::validate_custom_windows_tool_set(&tools)
                .map_err(target_invalid)?;
            let path = save_custom_windows_tools_strict(&tools)?;
            println!(
                "{}",
                serde_json::to_string_pretty(&serde_json::json!({
                    "status": "added",
                    "store": path.display().to_string(),
                    "tool": wcleaner_core::windows_tools::custom_windows_tool_spec(&tool),
                    "note": "custom tools are not brokered through the elevated helper; WCleaner rejects detectable elevation-requesting executables but does not validate actions inside the tool"
                }))?
            );
        }
        ToolsCommand::Edit {
            id,
            name,
            program,
            arguments,
            clear_args,
            mark_read_only,
            mark_state_changing,
            description,
        } => {
            let _lock = lock_custom_windows_tools()?;
            let mut tools = load_custom_windows_tools_strict()?;
            let Some(index) = tools.iter().position(|tool| tool.id == id) else {
                return Err(target_invalid("unknown custom Windows tool id"));
            };
            let mut updated = tools[index].clone();
            if let Some(name) = name {
                updated.name = name;
            }
            if let Some(program) = program {
                updated.program = program;
            }
            if clear_args {
                updated.arguments.clear();
            } else if !arguments.is_empty() {
                updated.arguments = arguments;
            }
            if mark_read_only {
                updated.changes_system_state = false;
            }
            if mark_state_changing {
                updated.changes_system_state = true;
            }
            if let Some(description) = description {
                updated.description = description;
            }
            wcleaner_core::windows_tools::validate_custom_windows_tool(&updated)
                .map_err(target_invalid)?;
            if let Some(rejection) =
                wcleaner_windows::custom_windows_tool_elevation_rejection(&updated.program)
            {
                return Err(target_invalid(rejection));
            }
            tools[index] = updated.clone();
            let path = save_custom_windows_tools_strict(&tools)?;
            println!(
                "{}",
                serde_json::to_string_pretty(&serde_json::json!({
                    "status": "updated",
                    "store": path.display().to_string(),
                    "tool": wcleaner_core::windows_tools::custom_windows_tool_spec(&updated),
                }))?
            );
        }
        ToolsCommand::Remove { id, confirm } => {
            if !confirm {
                return Err(approval_required(
                    "removing a custom Windows tool definition requires --confirm",
                ));
            }
            let _lock = lock_custom_windows_tools()?;
            let mut tools = load_custom_windows_tools_strict()?;
            let original_len = tools.len();
            tools.retain(|tool| tool.id != id);
            if tools.len() == original_len {
                return Err(target_invalid("unknown custom Windows tool id"));
            }
            let path = save_custom_windows_tools_strict(&tools)?;
            println!(
                "{}",
                serde_json::to_string_pretty(&serde_json::json!({
                    "status": "removed",
                    "id": id,
                    "store": path.display().to_string(),
                    "note": "only the launcher definition was removed; the target program was not altered"
                }))?
            );
        }
    }
    Ok(())
}

fn revo_export_compatibility_args(args: &[std::ffi::OsString]) -> Option<Vec<std::ffi::OsString>> {
    if !args
        .get(1)
        .is_some_and(|arg| arg.to_string_lossy().eq_ignore_ascii_case("/export"))
    {
        return None;
    }
    let mut output = None::<std::ffi::OsString>;
    let mut all = false;
    let mut traced = false;
    let mut format = None::<&'static str>;
    for arg in args.iter().skip(2) {
        let text = arg.to_string_lossy();
        if text.eq_ignore_ascii_case("/all") {
            if all {
                return None;
            }
            all = true;
        } else if text.eq_ignore_ascii_case("/traced") {
            if traced {
                return None;
            }
            traced = true;
        } else if text.eq_ignore_ascii_case("/txt")
            || text.eq_ignore_ascii_case("/html")
            || text.eq_ignore_ascii_case("/xls")
        {
            if format.is_some() {
                return None;
            }
            format = Some(if text.eq_ignore_ascii_case("/txt") {
                "txt"
            } else if text.eq_ignore_ascii_case("/html") {
                "html"
            } else {
                "xls"
            });
        } else if text.starts_with('/') || output.is_some() {
            return None;
        } else {
            output = Some(arg.clone());
        }
    }
    if all == traced {
        return None;
    }
    let output = output?;
    let format = format?;
    let mut translated = vec![args[0].clone()];
    if all {
        translated.extend(
            ["inventory", "export", "--format", format, "--output"]
                .into_iter()
                .map(std::ffi::OsString::from),
        );
    } else {
        translated.extend(
            ["trace", "logs", "--export", format, "--output"]
                .into_iter()
                .map(std::ffi::OsString::from),
        );
    }
    translated.push(output);
    Some(translated)
}

fn invalid_revo_regular_uninstall_args(program: std::ffi::OsString) -> Vec<std::ffi::OsString> {
    vec![program, "revo-regular-uninstall-syntax-error".into()]
}

fn revo_regular_uninstall_compatibility_args(
    args: &[std::ffi::OsString],
) -> Option<Vec<std::ffi::OsString>> {
    if !args
        .get(1)
        .is_some_and(|arg| arg.to_string_lossy().eq_ignore_ascii_case("/mu"))
    {
        return None;
    }
    let invalid = || invalid_revo_regular_uninstall_args(args[0].clone());
    let Some(name) = args.get(2).cloned() else {
        return Some(invalid());
    };
    if name.to_string_lossy().trim().is_empty() {
        return Some(invalid());
    }
    let mut path = None::<std::ffi::OsString>;
    let mut mode = None::<&'static str>;
    let mut bitness = None::<&'static str>;
    let mut execute = false;
    let mut passthrough = Vec::new();
    let mut index = 3;
    while index < args.len() {
        let arg = &args[index];
        let text = arg.to_string_lossy();
        if text.eq_ignore_ascii_case("/path") {
            if path.is_some() || index + 1 >= args.len() {
                return Some(invalid());
            }
            path = Some(args[index + 1].clone());
            index += 2;
        } else if text.eq_ignore_ascii_case("/mode") {
            if mode.is_some() || index + 1 >= args.len() {
                return Some(invalid());
            }
            let value = args[index + 1].to_string_lossy();
            mode = if value.eq_ignore_ascii_case("safe") {
                Some("safe")
            } else if value.eq_ignore_ascii_case("moderate") {
                Some("moderate")
            } else if value.eq_ignore_ascii_case("advanced") {
                Some("advanced")
            } else {
                return Some(invalid());
            };
            index += 2;
        } else if text.eq_ignore_ascii_case("/32") || text.eq_ignore_ascii_case("/64") {
            let value = if text.eq_ignore_ascii_case("/32") {
                "x86"
            } else {
                "x64"
            };
            if bitness.is_some() {
                return Some(invalid());
            }
            bitness = Some(value);
            index += 1;
        } else if text == "--execute" {
            if execute {
                return Some(invalid());
            }
            execute = true;
            index += 1;
        } else {
            passthrough.push(arg.clone());
            index += 1;
        }
    }
    let (Some(path), Some(mode), Some(bitness)) = (path, mode, bitness) else {
        return Some(invalid());
    };
    let path_text = path.to_string_lossy();
    if path_text.trim().is_empty() || path_text.ends_with('\\') || path_text.ends_with('/') {
        return Some(invalid());
    }
    let subcommand = if execute {
        "forced-clean"
    } else {
        "forced-scan"
    };
    let mut translated = vec![
        args[0].clone(),
        "uninstall".into(),
        subcommand.into(),
        "--exact-name".into(),
        name,
        "--path".into(),
        path,
        "--intensity".into(),
        mode.into(),
        "--bitness".into(),
        bitness.into(),
    ];
    translated.extend(passthrough);
    Some(translated)
}

fn invalid_revo_windows_app_args(program: std::ffi::OsString) -> Vec<std::ffi::OsString> {
    vec![program, "revo-windows-app-syntax-error".into()]
}

fn revo_windows_app_compatibility_args(
    args: &[std::ffi::OsString],
) -> Option<Vec<std::ffi::OsString>> {
    if !args
        .get(1)
        .is_some_and(|arg| arg.to_string_lossy().eq_ignore_ascii_case("/wa"))
    {
        return None;
    }
    let invalid = || invalid_revo_windows_app_args(args[0].clone());
    let Some(names) = args.get(2) else {
        return Some(invalid());
    };
    let names = names.to_string_lossy();
    let names = names.split(';').map(str::trim).collect::<Vec<_>>();
    if names.is_empty() || names.iter().any(|name| name.is_empty()) {
        return Some(invalid());
    }
    let mut execute = false;
    let mut passthrough = Vec::new();
    for arg in args.iter().skip(3) {
        if arg == "--execute" {
            if execute {
                return Some(invalid());
            }
            execute = true;
        } else {
            passthrough.push(arg.clone());
        }
    }
    let mut translated = vec![
        args[0].clone(),
        "windows-apps".into(),
        if execute {
            "remove".into()
        } else {
            "plan-remove".into()
        },
    ];
    for name in names {
        translated.push("--package-name".into());
        translated.push(name.into());
    }
    translated.extend(passthrough);
    Some(translated)
}

fn invalid_revo_browser_extension_args(program: std::ffi::OsString) -> Vec<std::ffi::OsString> {
    vec![program, "revo-browser-extension-syntax-error".into()]
}

fn revo_browser_extension_compatibility_args(
    args: &[std::ffi::OsString],
) -> Option<Vec<std::ffi::OsString>> {
    if !args
        .get(1)
        .is_some_and(|arg| arg.to_string_lossy().eq_ignore_ascii_case("/be"))
    {
        return None;
    }
    let invalid = || invalid_revo_browser_extension_args(args[0].clone());
    let Some(names) = args.get(2) else {
        return Some(invalid());
    };
    let names = names.to_string_lossy();
    let names = names.split(';').map(str::trim).collect::<Vec<_>>();
    if names.is_empty() || names.iter().any(|name| name.is_empty()) {
        return Some(invalid());
    }
    let mut browser = None::<&'static str>;
    let mut profile = None::<std::ffi::OsString>;
    let mut execute = false;
    let mut passthrough = Vec::new();
    let mut index = 3;
    while index < args.len() {
        let arg = &args[index];
        let text = arg.to_string_lossy();
        let browser_flag = if text.eq_ignore_ascii_case("/ie") {
            Some("internet-explorer")
        } else if text.eq_ignore_ascii_case("/edge") {
            Some("edge")
        } else if text.eq_ignore_ascii_case("/chrome") {
            Some("chrome")
        } else if text.eq_ignore_ascii_case("/firefox") {
            Some("firefox")
        } else if text.eq_ignore_ascii_case("/opera") {
            Some("opera")
        } else {
            None
        };
        if let Some(browser_flag) = browser_flag {
            if browser.is_some() {
                return Some(invalid());
            }
            browser = Some(browser_flag);
            if index + 1 < args.len() {
                let next = args[index + 1].to_string_lossy();
                if !next.starts_with('/') && !next.starts_with("--") {
                    if profile.is_some() {
                        return Some(invalid());
                    }
                    profile = Some(args[index + 1].clone());
                    index += 2;
                } else {
                    index += 1;
                }
            } else {
                index += 1;
            }
        } else if text == "--execute" {
            if execute {
                return Some(invalid());
            }
            execute = true;
            index += 1;
        } else if !text.starts_with('/') && !text.starts_with("--") {
            let database_value = index > 0 && args[index - 1] == "--database";
            if !database_value {
                return Some(invalid());
            }
            passthrough.push(arg.clone());
            index += 1;
        } else {
            passthrough.push(arg.clone());
            index += 1;
        }
    }
    let Some(browser) = browser else {
        return Some(invalid());
    };
    let mut translated = vec![
        args[0].clone(),
        "browser".into(),
        if execute {
            "extension-remove".into()
        } else {
            "extension-plan".into()
        },
    ];
    for name in names {
        translated.push("--extension-name".into());
        translated.push(name.into());
    }
    translated.push("--browser".into());
    translated.push(browser.into());
    if let Some(profile) = profile {
        translated.push("--profile".into());
        translated.push(profile);
    } else {
        translated.push("--default-profile".into());
    }
    translated.extend(passthrough);
    Some(translated)
}

fn invalid_revo_update_args(program: std::ffi::OsString) -> Vec<std::ffi::OsString> {
    vec![program, "revo-update-syntax-error".into()]
}

fn revo_update_compatibility_args(args: &[std::ffi::OsString]) -> Option<Vec<std::ffi::OsString>> {
    if !args
        .get(1)
        .is_some_and(|arg| arg.to_string_lossy().eq_ignore_ascii_case("/update"))
    {
        return None;
    }
    if args.len() == 3 && args[2].to_string_lossy().eq_ignore_ascii_case("/silent") {
        return Some(vec![
            args[0].clone(),
            "update".into(),
            "compatibility-silent".into(),
        ]);
    }
    Some(invalid_revo_update_args(args[0].clone()))
}

fn translate_subcommand_slash_help_args(args: &mut [std::ffi::OsString]) {
    let mut match_value_pending = false;
    for arg in args.iter_mut().skip(2) {
        let text = arg.to_string_lossy();
        if match_value_pending {
            match_value_pending = false;
            continue;
        }
        if text.eq_ignore_ascii_case("/m") || text == "--match-name" {
            match_value_pending = true;
            continue;
        }
        if text.eq_ignore_ascii_case("/help") || text == "/?" {
            *arg = "--help".into();
        }
    }
}

fn compatibility_args() -> Vec<std::ffi::OsString> {
    let mut args: Vec<std::ffi::OsString> = std::env::args_os().collect();
    if let Some(translated) = revo_export_compatibility_args(&args) {
        return translated;
    }
    if let Some(translated) = revo_regular_uninstall_compatibility_args(&args) {
        return translated;
    }
    if let Some(translated) = revo_windows_app_compatibility_args(&args) {
        return translated;
    }
    if let Some(translated) = revo_browser_extension_compatibility_args(&args) {
        return translated;
    }
    if let Some(translated) = revo_update_compatibility_args(&args) {
        return translated;
    }
    if args
        .get(1)
        .is_some_and(|arg| arg.to_string_lossy().eq_ignore_ascii_case("/hunter"))
    {
        args[1] = "picker".into();
        return args;
    }
    if args
        .get(1)
        .is_some_and(|arg| arg.to_string_lossy().eq_ignore_ascii_case("/tu"))
    {
        let mut translated = vec![args[0].clone(), "trace".into(), "execute-uninstall".into()];
        if let Some(name) = args.get(2) {
            translated.push("--log-name".into());
            translated.push(name.clone());
        }
        translated.extend(args.iter().skip(3).cloned());
        return translated;
    }
    if args.get(1).is_some_and(|arg| {
        let text = arg.to_string_lossy();
        text.eq_ignore_ascii_case("/help") || text == "/?"
    }) {
        args[1] = "--help".into();
    }
    if !inventory_aliases::translate(&mut args) {
        translate_subcommand_slash_help_args(&mut args);
    }
    args
}

fn resolve_trace_log_id(
    library: &wcleaner_trace_library::TraceLibrary,
    log_id: Option<&str>,
    log_name: Option<&str>,
) -> anyhow::Result<String> {
    let Some(log_name) = log_name else {
        return log_id
            .map(str::to_string)
            .ok_or_else(|| target_invalid("either --log-id or --log-name is required"));
    };
    let summaries = library
        .list()
        .map_err(|error| target_invalid(format!("trace library unavailable: {error}")))?;
    let matches = summaries
        .iter()
        .filter(|summary| summary.display_name.eq_ignore_ascii_case(log_name))
        .collect::<Vec<_>>();
    if matches.len() != 1 {
        return Err(target_invalid(format!(
            "exact trace log name must resolve to exactly one log, found {}",
            matches.len()
        )));
    }
    Ok(matches[0].log_id.clone())
}

fn validate_trace_mode_selection(
    log: &wcleaner_trace_library::TraceLog,
    mode: &str,
    select: &[u64],
    require_custom_selection: bool,
) -> anyhow::Result<Vec<u64>> {
    if mode != "custom" {
        if !select.is_empty() {
            return Err(target_invalid(
                "--select is valid only with --mode custom; broad modes never reinterpret item-specific consent",
            ));
        }
        return Ok(Vec::new());
    }
    if select.is_empty() {
        if require_custom_selection {
            return Err(target_invalid(
                "custom mode requires --select with at least one record sequence from the read-only plan output",
            ));
        }
        return Ok(Vec::new());
    }
    let selected = select
        .iter()
        .copied()
        .collect::<std::collections::BTreeSet<_>>();
    let known = log
        .normalized_trace
        .records
        .iter()
        .map(|record| record.sequence)
        .collect::<std::collections::BTreeSet<_>>();
    let unknown = selected.difference(&known).copied().collect::<Vec<_>>();
    if !unknown.is_empty() {
        return Err(target_invalid(format!(
            "custom selection contains unknown trace record sequence(s): {unknown:?}"
        )));
    }
    let not_executable = log
        .normalized_trace
        .records
        .iter()
        .filter(|record| {
            selected.contains(&record.sequence)
                && (record.operation != wcleaner_tracing::NormalizedOperation::Create
                    || record.disposition == wcleaner_tracing::ReplayDisposition::Blocked)
        })
        .map(|record| record.sequence)
        .collect::<Vec<_>>();
    if !not_executable.is_empty() {
        return Err(target_invalid(format!(
            "custom selection contains sequence(s) that are not executable create records and remain review-only: {not_executable:?}"
        )));
    }
    Ok(selected.into_iter().collect())
}

#[inline(never)]
fn run_parsed(cli: Cli) -> anyhow::Result<()> {
    match cli.command {
        Command::Uninstall {
            command:
                UninstallCommand::Execute {
                    stable_id,
                    database,
                    approve,
                    approve_automatic_cleanup,
                    allow_restore_point_unavailable,
                    allow_unsigned_uninstaller,
                    intensity,
                    max_depth,
                    max_entries,
                    exclusions,
                    all_user_profiles,
                    search_locations,
                    selected_cleanup_targets,
                    traced_log,
                    traced_mode,
                },
        } => {
            if !approve {
                return Err(approval_required(
                    "uninstall execution requires --approve after reviewing the exact target",
                ));
            }
            if !approve_automatic_cleanup {
                return Err(approval_required(
                    "full uninstall execution requires --approve-automatic-cleanup; use execute-vendor for vendor-only",
                ));
            }
            let entries = wcleaner_windows::discover_desktop_installs()?;
            let matches = entries
                .iter()
                .filter(|entry| entry.stable_id == stable_id)
                .collect::<Vec<_>>();
            if matches.len() != 1 {
                return Err(target_invalid(format!(
                    "stable install ID must resolve to exactly one entry, found {}",
                    matches.len()
                )));
            }
            let entry = matches[0];
            let vendor_target = vendor_uninstall_target(entry, false, allow_unsigned_uninstaller)?;
            let user_sid = wcleaner_windows::current_user_sid()
                .ok_or_else(|| anyhow::anyhow!("current user SID unavailable"))?;
            let now = std::time::SystemTime::now()
                .duration_since(std::time::UNIX_EPOCH)?
                .as_secs();
            let vendor_plan = wcleaner_core::OperationPlan {
                id: format!(
                    "cli-vendor-uninstall-{}",
                    wcleaner_core::stable_hex_digest(
                        format!("{}|{now}|{user_sid}", entry.stable_id).as_bytes()
                    )
                ),
                module: wcleaner_core::Module::DesktopUninstall,
                account_scope: entry.account_scope.clone(),
                scan_intensity: Some(wcleaner_core::ScanIntensity::Safe),
                targets: vec![vendor_target],
                requested_by_sid: user_sid.clone(),
                created_epoch_seconds: now,
            };
            let vendor_approval = wcleaner_core::Approval {
                operation_id: vendor_plan.id.clone(),
                plan_fingerprint: vendor_plan.fingerprint(),
                account_scope: vendor_plan.account_scope.clone(),
                granted_by_sid: user_sid.clone(),
                expires_epoch_seconds: now + 900,
            };
            let mut vendor_executor =
                connect_elevated_executor(&vendor_plan, &vendor_approval, now)?;
            let mut store = wcleaner_storage::Store::open(&database)?;
            let cancellation = cli_cancellation_token()?;
            let restore_point_policy = if allow_restore_point_unavailable {
                wcleaner_engine::RestorePointFallbackPolicy::AllowUnavailableExplicitly
            } else {
                wcleaner_engine::RestorePointFallbackPolicy::RequireVerifiedNew
            };
            let vendor_execution =
                wcleaner_engine::execute_vendor_uninstall_with_restore_preflight(
                    &mut store,
                    &vendor_plan,
                    &vendor_approval,
                    &mut vendor_executor,
                    &mut || cancellation.load(std::sync::atomic::Ordering::Relaxed),
                    now,
                    wcleaner_engine::VendorUninstallExecutionOptions {
                        mode: wcleaner_engine::VendorUninstallMode::Interactive,
                        restore_point_fallback: restore_point_policy,
                    },
                )
                .map_err(engine_execution_error)?;
            let restore_point = vendor_execution.restore_point;
            let vendor_report = vendor_execution.vendor;
            if vendor_report.failed_items > 0
                || vendor_report.cancelled
                || vendor_report.pending_restart
            {
                println!(
                    "{}",
                    serde_json::to_string_pretty(&serde_json::json!({
                        "restore_point": restore_point.clone(),
                        "vendor": vendor_report,
                        "cleanup": serde_json::Value::Null,
                        "cleanup_skipped": true,
                    }))?
                );
                return Ok(());
            }

            let scan_level: wcleaner_core::ScanIntensity = intensity.into();
            let (file_roots, _, search_locations_used, skipped_search_locations) =
                file_scan_roots_with_custom_locations(entry, all_user_profiles, &search_locations);
            let file_report =
                wcleaner_scanner::scan_file_roots(&wcleaner_scanner::FileScanOptions {
                    roots: file_roots,
                    intensity: scan_level.clone(),
                    custom_exclusions: exclusions.clone(),
                    max_depth,
                    max_entries,
                    cancel_after_entries: None,
                    cancel_requested: Some(cancellation.clone()),
                });
            let registry_report = wcleaner_scanner::scan_registry_roots(
                &wcleaner_windows::WindowsRegistryProvider,
                &wcleaner_scanner::RegistryScanOptions {
                    roots: wcleaner_windows::registry_scan_roots_for_install(entry),
                    intensity: scan_level.clone(),
                    custom_exclusions: exclusions.clone(),
                    max_depth,
                    max_entries,
                    cancel_after_entries: None,
                    cancel_requested: Some(cancellation.clone()),
                },
            );
            if file_report.cancelled || registry_report.cancelled {
                println!(
                    "{}",
                    serde_json::to_string_pretty(&serde_json::json!({
                        "restore_point": restore_point.clone(),
                        "vendor": vendor_report,
                        "cleanup": serde_json::Value::Null,
                        "cleanup_skipped": true,
                        "cancelled_before_cleanup": true,
                    }))?
                );
                return Err(operation_cancelled(
                    "post-uninstall scan was cancelled; cleanup mutation was not started",
                ));
            }
            let mut automatic_cleanup_target_count = 0usize;
            let cleanup_targets = if let Some(log_id) = &traced_log {
                // Traced uninstall integration: precise capture records replace
                // heuristic leftover guessing. Every record is reconciled
                // against live state; review/blocked/unresolvable records are
                // never executed here — inspect them with trace plan-uninstall.
                let library =
                    wcleaner_trace_library::TraceLibrary::new(default_trace_library_root());
                let bytes = library
                    .export_archive(log_id)
                    .map_err(|error| target_invalid(format!("trace log unavailable: {error}")))?;
                let log = wcleaner_trace_library::decode_trace_log(&bytes)
                    .map_err(|error| target_invalid(format!("trace log invalid: {error}")))?;
                if !["complete", "advanced"].contains(&traced_mode.as_str()) {
                    return Err(target_invalid(format!(
                        "integrated traced mode must be complete or advanced: {traced_mode} (custom sequence selection is only available through trace execute-uninstall)"
                    )));
                }
                let traced = plan_traced_uninstall(&log, &traced_mode, &[]);
                let (mut traced_targets, traced_reviews) =
                    reconcile_traced_targets(&traced.deletion_targets, &traced.automatic_records);
                // Deepest paths first: quarantining a parent directory or
                // registry key before its children would make the child
                // operations meaningless.
                sort_traced_targets_deepest_first(&mut traced_targets);
                if !traced_reviews.is_empty() {
                    println!(
                        "{}",
                        serde_json::to_string_pretty(&serde_json::json!({
                            "traced_cleanup_notice": "some traced targets were reconciled into review and will not be executed",
                            "reconciled_count": traced_reviews.len(),
                        }))?
                    );
                }
                traced_targets
            } else {
                let automatic_cleanup_targets =
                    wcleaner_scanner::automatic_cleanup_targets(&file_report, &registry_report);
                automatic_cleanup_target_count = automatic_cleanup_targets.len();
                select_automatic_cleanup_targets(
                    &automatic_cleanup_targets,
                    &selected_cleanup_targets,
                )?
            };
            let cleanup_target_count = cleanup_targets.len();
            let selected_target_identities = cleanup_targets
                .iter()
                .map(cleanup_target_identity)
                .collect::<Vec<_>>();
            let cleanup_report = if cleanup_targets.is_empty() {
                None
            } else {
                let cleanup_now = std::time::SystemTime::now()
                    .duration_since(std::time::UNIX_EPOCH)?
                    .as_secs();
                let cleanup_plan = wcleaner_core::OperationPlan {
                    id: format!(
                        "cli-leftover-cleanup-{}",
                        wcleaner_core::stable_hex_digest(
                            format!("{}|{cleanup_now}|{user_sid}", entry.stable_id).as_bytes()
                        )
                    ),
                    module: wcleaner_core::Module::DesktopUninstall,
                    account_scope: entry.account_scope.clone(),
                    scan_intensity: Some(scan_level),
                    targets: cleanup_targets,
                    requested_by_sid: user_sid.clone(),
                    created_epoch_seconds: cleanup_now,
                };
                let cleanup_approval = wcleaner_core::Approval {
                    operation_id: cleanup_plan.id.clone(),
                    plan_fingerprint: cleanup_plan.fingerprint(),
                    account_scope: cleanup_plan.account_scope.clone(),
                    granted_by_sid: user_sid,
                    expires_epoch_seconds: wcleaner_core::approval_expiration_epoch_seconds(
                        cleanup_now,
                        cleanup_plan.targets.len(),
                    )
                    .max(cleanup_now + 900),
                };
                let mut cleanup_executor =
                    connect_elevated_executor(&cleanup_plan, &cleanup_approval, cleanup_now)?;
                Some(wcleaner_engine::execute_plan(
                    &mut store,
                    &cleanup_plan,
                    &cleanup_approval,
                    &mut cleanup_executor,
                    &mut || cancellation.load(std::sync::atomic::Ordering::Relaxed),
                    cleanup_now,
                )?)
            };
            let cleanup_executed = cleanup_report.is_some();
            print_operation_output(&serde_json::json!({
                "vendor": vendor_report,
                "restore_point": restore_point,
                "cleanup": cleanup_report,
                "cleanup_skipped": false,
                "post_uninstall_scan": {
                    "search_locations": search_locations_used,
                    "skipped_search_locations": skipped_search_locations,
                    "file_candidates": file_report.candidates.len(),
                    "registry_candidates": registry_report.candidates.len(),
                    "automatic_target_count": automatic_cleanup_target_count,
                    "selected_target_count": cleanup_target_count,
                    "selected_target_identities": selected_target_identities,
                    "automatic_targets_executed": cleanup_executed,
                }
            }))?;
        }
        Command::Uninstall {
            command: UninstallCommand::PauseBatch,
        } => {
            let flag = batch_pause_flag_path();
            if let Some(parent) = flag.parent() {
                std::fs::create_dir_all(parent).ok();
            }
            std::fs::write(
                &flag,
                "pause requested
",
            )?;
            print_operation_output(&serde_json::json!({
                "pause_requested": true,
                "flag": flag.display().to_string(),
                "note": "running vendor batches stop at the next item boundary; in-flight uninstallers are never interrupted; resume with uninstall resume-vendor-batch",
            }))?;
        }
        Command::Uninstall {
            command: UninstallCommand::ClearBatchPause,
        } => {
            let flag = batch_pause_flag_path();
            let existed = flag.exists();
            if existed {
                std::fs::remove_file(&flag)?;
            }
            print_operation_output(&serde_json::json!({
                "pause_cleared": existed,
            }))?;
        }
        Command::Uninstall {
            command:
                UninstallCommand::ResumeVendorBatch {
                    operation_id,
                    database,
                    approve,
                    retry_failed,
                    allow_restore_point_unavailable,
                },
        } => {
            if !approve {
                return Err(approval_required(
                    "vendor batch resume requires --approve after reviewing the operation state",
                ));
            }
            // Resuming is explicit intent to continue the queue: a stale pause
            // request must not silently re-pause the very batch the operator
            // just approved to run.
            let flag = batch_pause_flag_path();
            if flag.exists() {
                std::fs::remove_file(&flag).ok();
            }
            let _ = allow_restore_point_unavailable;
            let user_sid = wcleaner_windows::current_user_sid()
                .ok_or_else(|| anyhow::anyhow!("current user SID unavailable"))?;
            let now = std::time::SystemTime::now()
                .duration_since(std::time::UNIX_EPOCH)?
                .as_secs();
            let mut store = wcleaner_storage::Store::open(&database)?;
            // The approval must bind to the stored plan exactly — a resume
            // approval that does not match the original fingerprint is
            // rejected by the engine, so the fingerprint is reconstructed
            // from durable state rather than trusted from the command line.
            let plan = store
                .operation_plan(&operation_id)?
                .ok_or_else(|| target_invalid(format!("unknown operation id: {operation_id}")))?;
            wcleaner_engine::validate_restart_resume_ready(&store, &operation_id)
                .map_err(engine_execution_error)?;
            let approval = wcleaner_core::Approval {
                operation_id: operation_id.clone(),
                plan_fingerprint: plan.fingerprint(),
                account_scope: plan.account_scope.clone(),
                granted_by_sid: user_sid,
                expires_epoch_seconds: wcleaner_core::approval_expiration_epoch_seconds(
                    now,
                    plan.targets.len(),
                ),
            };
            if retry_failed {
                // Retry is a deliberate scope expansion, not silent resume
                // behavior: failed items are reset to pending so the engine's
                // pending-only resume picks them up, and the operation itself
                // transitions back to a resumable state. The conservative
                // failed-means-unknown guard exists for implicit resume; an
                // explicit --retry-failed approval IS the manual review that
                // guard demands, and re-execution resolves the unknown outcome
                // with a fresh one. Cancellation outcomes (vendor exit
                // 1602/1223) are excluded — rerunning those just re-prompts
                // the same user refusal.
                store.update_operation_state(
                    &operation_id,
                    wcleaner_storage::OperationState::Interrupted,
                    &serde_json::json!({"reason": "explicit retry-failed resume approved"}),
                    now,
                )?;
                let failed_ids = failed_install_stable_ids(&store, &operation_id)?;
                for item in store.all_operation_items(&operation_id)? {
                    if item.state != "failed" {
                        continue;
                    }
                    let stable = serde_json::from_str::<serde_json::Value>(&item.target_json)
                        .ok()
                        .and_then(|target| {
                            target
                                .get("InstallEntry")?
                                .get("stable_id")?
                                .as_str()
                                .map(str::to_string)
                        });
                    let retryable = stable.as_ref().is_some_and(|sid| failed_ids.contains(sid));
                    let target: wcleaner_core::CleanupTarget =
                        serde_json::from_str(&item.target_json).map_err(|error| {
                            anyhow::anyhow!("stored resume target is not parseable: {error}")
                        })?;
                    if retryable {
                        store.record_item_checkpoint(
                            &operation_id,
                            &target,
                            wcleaner_storage::OperationItemState::Pending,
                            &serde_json::json!({"reason": "explicit retry-failed resume"}),
                            now,
                        )?;
                    } else {
                        // Cancellation outcomes transition to skipped rather
                        // than staying failed: the user refused inside the
                        // vendor uninstaller, which is a decision, not an
                        // unknown outcome — and the engine correctly refuses
                        // resume while any failed item remains.
                        store.record_item_checkpoint(
                            &operation_id,
                            &target,
                            wcleaner_storage::OperationItemState::Skipped,
                            &serde_json::json!({"reason": "user-cancelled vendor uninstall is not retried"}),
                            now,
                        )?;
                    }
                }
            }
            let mut executor = connect_elevated_executor(&plan, &approval, now)?;
            let cancellation = cli_cancellation_token()?;
            let report = wcleaner_engine::resume_vendor_uninstall_operation(
                &mut store,
                &operation_id,
                &approval,
                &mut executor,
                &mut || cancellation.load(std::sync::atomic::Ordering::Relaxed),
                now,
            )
            .map_err(engine_execution_error)?;
            let item_outcomes = vendor_operation_item_outcomes(&store, &operation_id)?;
            print_operation_output(&serde_json::json!({
                "operation_id": report.operation_id,
                "resumed": true,
                "completed_items": report.completed_items,
                "failed_items": report.failed_items,
                "cancelled": report.cancelled,
                "pending_restart": report.pending_restart,
                "items": item_outcomes,
            }))?;
        }
        Command::Uninstall {
            command:
                UninstallCommand::ExecuteVendor {
                    stable_id,
                    database,
                    approve,
                    forced_msi,
                    prefer_quiet,
                    interactive_fallback,
                    allow_restore_point_unavailable,
                    allow_unsigned_uninstaller,
                },
        } => {
            let entries = wcleaner_windows::discover_desktop_installs()?;
            let output = execute_vendor_uninstall_batch(
                &entries,
                &stable_id,
                &database,
                approve,
                VendorBatchOptions {
                    forced_msi,
                    prefer_quiet,
                    interactive_fallback,
                    allow_restore_point_unavailable,
                    allow_unsigned_uninstaller,
                },
            )?;
            print_operation_output(&output)?;
        }
        Command::Uninstall {
            command:
                UninstallCommand::ForcedClean {
                    exact_name,
                    bitness,
                    path,
                    intensity,
                    max_depth,
                    max_entries,
                    exclusions,
                    search_locations,
                    database,
                    approve,
                    approve_automatic_cleanup,
                    approval_fingerprint,
                    selected_cleanup_targets,
                    inventory_fixture,
                },
        } => {
            if !approve || !approve_automatic_cleanup {
                return Err(approval_required(
                    "forced cleanup requires --approve and --approve-automatic-cleanup after reviewing scan output",
                ));
            }
            let scan_level: wcleaner_core::ScanIntensity = intensity.into();
            let cancel_requested = cli_cancellation_token()?;
            let fixture_entries = inventory_fixture
                .as_ref()
                .map(|path| load_desktop_install_entries_for_cli(Some(path)))
                .transpose()?;
            let outcome = scan_forced_removal_target(
                exact_name.as_deref(),
                ForcedScanOptions {
                    bitness: bitness.map(wcleaner_core::RegistryView::from),
                    path,
                    entries_override: fixture_entries.as_deref(),
                    intensity: scan_level.clone(),
                    max_depth,
                    max_entries,
                    exclusions: &exclusions,
                    search_locations: &search_locations,
                    cancel_requested: Some(cancel_requested),
                },
            )?;
            if outcome.file_report.cancelled || outcome.registry_report.cancelled {
                return Err(operation_cancelled(
                    "forced cleanup scan was cancelled; no cleanup mutation was started",
                ));
            }
            let targets = select_automatic_cleanup_targets(
                &outcome.automatic_cleanup_targets,
                &selected_cleanup_targets,
            )?;
            require_reviewed_target_set(&targets, &approval_fingerprint, "forced cleanup")?;
            let selected_target_count = targets.len();
            if targets.is_empty() {
                println!(
                    "{}",
                    serde_json::to_string_pretty(&serde_json::json!({
                        "status": "no_automatic_candidates",
                        "target_kind": outcome.target_kind,
                        "target": outcome.target_identity,
                        "account_scope": &outcome.account_scope,
                        "resolution": &outcome.resolution,
                    }))?
                );
                return Ok(());
            }
            let user_sid = wcleaner_windows::current_user_sid()
                .ok_or_else(|| anyhow::anyhow!("current user SID unavailable"))?;
            let now = std::time::SystemTime::now()
                .duration_since(std::time::UNIX_EPOCH)?
                .as_secs();
            let plan = wcleaner_core::OperationPlan {
                id: format!(
                    "cli-forced-clean-{}",
                    wcleaner_core::stable_hex_digest(
                        format!("{}|{now}|{user_sid}", outcome.target_identity).as_bytes()
                    )
                ),
                module: wcleaner_core::Module::ForcedRemoval,
                account_scope: outcome.account_scope.clone(),
                scan_intensity: Some(scan_level),
                targets,
                requested_by_sid: user_sid.clone(),
                created_epoch_seconds: now,
            };
            let approval = wcleaner_core::Approval {
                operation_id: plan.id.clone(),
                plan_fingerprint: plan.fingerprint(),
                account_scope: plan.account_scope.clone(),
                granted_by_sid: user_sid,
                expires_epoch_seconds: wcleaner_core::approval_expiration_epoch_seconds(
                    now,
                    plan.targets.len(),
                ),
            };
            let mut executor = connect_elevated_executor(&plan, &approval, now)?;
            let mut store = wcleaner_storage::Store::open(&database)?;
            let cancellation = cli_cancellation_token()?;
            let report = wcleaner_engine::execute_plan(
                &mut store,
                &plan,
                &approval,
                &mut executor,
                &mut || cancellation.load(std::sync::atomic::Ordering::Relaxed),
                now,
            )?;
            print_operation_output(&serde_json::json!({
                "target_kind": outcome.target_kind,
                "target": outcome.target_identity,
                "account_scope": &outcome.account_scope,
                "resolution": &outcome.resolution,
                "selected_target_count": selected_target_count,
                "cleanup": report,
            }))?;
        }
        Command::Uninstall {
            command:
                UninstallCommand::ForcedScan {
                    exact_name,
                    bitness,
                    path,
                    intensity,
                    max_depth,
                    max_entries,
                    exclusions,
                    search_locations,
                    selected_cleanup_targets,
                    trace_log_query,
                    trace_library,
                    inventory_fixture,
                },
        } => {
            let scan_level: wcleaner_core::ScanIntensity = intensity.into();
            let cancel_requested = cli_cancellation_token()?;
            let fixture_entries = inventory_fixture
                .as_ref()
                .map(|path| load_desktop_install_entries_for_cli(Some(path)))
                .transpose()?;
            let outcome = scan_forced_removal_target(
                exact_name.as_deref(),
                ForcedScanOptions {
                    bitness: bitness.map(wcleaner_core::RegistryView::from),
                    path,
                    entries_override: fixture_entries.as_deref(),
                    intensity: scan_level,
                    max_depth,
                    max_entries,
                    exclusions: &exclusions,
                    search_locations: &search_locations,
                    cancel_requested: Some(cancel_requested),
                },
            )?;
            let selected_targets = select_automatic_cleanup_targets(
                &outcome.automatic_cleanup_targets,
                &selected_cleanup_targets,
            )?;
            let log_suggestions = catalog_evidence::combined_for_optional_query(
                &trace_library,
                outcome.suggestion_query.as_ref(),
                &catalog_trust_store_path(),
                &catalog_cache_root(),
                outcome.suggestion_identity_source,
            );
            let catalog_match = if outcome.suggestion_query.is_some() {
                log_suggestions["catalog_match"].clone()
            } else {
                serde_json::Value::Null
            };
            let trace_log_lookup = if let Some(query) = trace_log_query.as_deref() {
                if query.trim().is_empty() {
                    return Err(target_invalid("trace log lookup query must not be empty"));
                }
                let library = wcleaner_trace_library::TraceLibrary::new(&trace_library);
                let matches = library
                    .search(query)
                    .map_err(|error| target_invalid(format!("trace log lookup failed: {error}")))?;
                serde_json::json!({
                    "query": query,
                    "library": trace_library,
                    "match_count": matches.len(),
                    "matches": matches,
                    "read_only": true,
                })
            } else {
                serde_json::Value::Null
            };
            let file_report = &outcome.file_report;
            let registry_report = &outcome.registry_report;
            println!(
                "{}",
                serde_json::to_string_pretty(&serde_json::json!({
                    "scan_only": true,
                    "mutation_enabled": false,
                    "target_kind": outcome.target_kind,
                    "target": outcome.target_identity,
                    "account_scope": &outcome.account_scope,
                    "resolution": &outcome.resolution,
                    "trace_log_lookup": trace_log_lookup,
                    "catalog_match": catalog_match,
                    "log_suggestions": log_suggestions,
                    "file_scan": {
                        "candidates": file_report.candidates.len(),
                        "issues": file_report.issues.len(),
                        "truncated": file_report.truncated,
                        "cancelled": file_report.cancelled,
                        "reclaimable_bytes": wcleaner_scanner::total_reclaimable_bytes(file_report),
                        "preview": file_report.candidates.iter().take(100).collect::<Vec<_>>(),
                        "issue_preview": file_report.issues.iter().take(20).collect::<Vec<_>>(),
                    },
                    "registry_scan": {
                        "candidates": registry_report.candidates.len(),
                        "issues": registry_report.issues.len(),
                        "truncated": registry_report.truncated,
                        "cancelled": registry_report.cancelled,
                        "preview": registry_report.candidates.iter().take(100).collect::<Vec<_>>(),
                        "issue_preview": registry_report.issues.iter().take(20).collect::<Vec<_>>(),
                    },
                    "automatic_cleanup": {
                        "candidate_count": outcome.automatic_cleanup_targets.len(),
                        "target_identity_preview": outcome.automatic_cleanup_targets.iter().take(100).map(cleanup_target_identity).collect::<Vec<_>>(),
                        "selected_target_count": selected_targets.len(),
                        "selected_target_identities": selected_targets.iter().map(cleanup_target_identity).collect::<Vec<_>>(),
                        "targets": selected_targets,
                        "approval_fingerprint": cleanup_target_set_fingerprint(&selected_targets),
                    }
                }))?
            );
        }
        Command::Uninstall {
            command:
                UninstallCommand::PlanVendorBatch {
                    stable_id,
                    forced_msi,
                    prefer_quiet,
                    inventory_fixture,
                },
        } => {
            let entries = load_desktop_install_entries_for_cli(inventory_fixture.as_ref())?;
            let selected =
                resolve_vendor_batch_entries(&entries, &stable_id, forced_msi, prefer_quiet)?;
            let items = selected
                .iter()
                .map(|entry| {
                    let invocation = if forced_msi {
                        wcleaner_windows::resolve_forced_msi_uninstall_invocation(
                            &entries,
                            &entry.stable_id,
                        )
                    } else {
                        if prefer_quiet {
                            wcleaner_windows::resolve_vendor_uninstall_invocation_preferring_quiet(
                                &entries,
                                &entry.stable_id,
                            )
                        } else {
                            wcleaner_windows::resolve_vendor_uninstall_invocation(
                                &entries,
                                &entry.stable_id,
                            )
                        }
                    };
                    serde_json::json!({
                        "stable_id": entry.stable_id,
                        "display_name": entry.display_name,
                        "version": entry.version,
                        "publisher": entry.publisher,
                        "account_scope": entry.account_scope,
                        "registry_view": entry.registry_view,
                        "identity_sha256": wcleaner_core::install_entry_identity_hash(entry),
                        "invocation": invocation.ok(),
                    })
                })
                .collect::<Vec<_>>();
            println!(
                "{}",
                serde_json::to_string_pretty(&serde_json::json!({
                    "scan_only": true,
                    "mutation_enabled": false,
                    "forced_msi": forced_msi,
                    "prefer_quiet": prefer_quiet,
                    "batch_size": items.len(),
                    "items": items,
                }))?
            );
        }
        Command::Uninstall {
            command:
                UninstallCommand::Plan {
                    stable_id,
                    intensity,
                    max_depth,
                    max_entries,
                    exclusions,
                    all_user_profiles,
                    search_locations,
                    trace_library,
                    inventory_fixture,
                },
        } => {
            let entries = load_desktop_install_entries_for_cli(inventory_fixture.as_ref())?;
            let matches = entries
                .iter()
                .filter(|entry| entry.stable_id == stable_id)
                .collect::<Vec<_>>();
            if matches.len() != 1 {
                return Err(target_invalid(format!(
                    "stable install ID must resolve to exactly one entry, found {}",
                    matches.len()
                )));
            }
            let entry = matches[0];
            let invocation =
                wcleaner_windows::resolve_vendor_uninstall_invocation(&entries, &entry.stable_id)
                    .map_err(|error| anyhow::anyhow!(error.to_string()))?;
            let user_sid = wcleaner_windows::current_user_sid()
                .ok_or_else(|| anyhow::anyhow!("current user SID unavailable"))?;
            let now = std::time::SystemTime::now()
                .duration_since(std::time::UNIX_EPOCH)?
                .as_secs();
            let target = wcleaner_core::install_entry_cleanup_target(entry);
            let mut plan = wcleaner_core::OperationPlan {
                id: format!(
                    "cli-uninstall-{}",
                    wcleaner_core::stable_hex_digest(
                        format!("{}|{now}|{user_sid}", entry.stable_id).as_bytes()
                    )
                ),
                module: wcleaner_core::Module::DesktopUninstall,
                account_scope: entry.account_scope.clone(),
                scan_intensity: Some(intensity.clone().into()),
                targets: vec![target],
                requested_by_sid: user_sid.clone(),
                created_epoch_seconds: now,
            };
            let scan_level: wcleaner_core::ScanIntensity = intensity.into();
            let (
                file_roots,
                profile_location_report,
                search_locations_used,
                skipped_search_locations,
            ) = file_scan_roots_with_custom_locations(entry, all_user_profiles, &search_locations);
            let scan_cancellation = cli_cancellation_token()?;
            let file_report =
                wcleaner_scanner::scan_file_roots(&wcleaner_scanner::FileScanOptions {
                    roots: file_roots,
                    intensity: scan_level.clone(),
                    custom_exclusions: exclusions.clone(),
                    max_depth,
                    max_entries,
                    cancel_after_entries: None,
                    cancel_requested: Some(scan_cancellation.clone()),
                });
            let registry_report = wcleaner_scanner::scan_registry_roots(
                &wcleaner_windows::WindowsRegistryProvider,
                &wcleaner_scanner::RegistryScanOptions {
                    roots: wcleaner_windows::registry_scan_roots_for_install(entry),
                    intensity: scan_level,
                    custom_exclusions: exclusions.clone(),
                    max_depth,
                    max_entries,
                    cancel_after_entries: None,
                    cancel_requested: Some(scan_cancellation),
                },
            );
            let automatic_cleanup_targets =
                wcleaner_scanner::automatic_cleanup_targets(&file_report, &registry_report);
            plan.targets
                .extend(automatic_cleanup_targets.iter().cloned());
            let approval = wcleaner_core::Approval {
                operation_id: plan.id.clone(),
                plan_fingerprint: plan.fingerprint(),
                account_scope: plan.account_scope.clone(),
                granted_by_sid: user_sid,
                expires_epoch_seconds: wcleaner_core::approval_expiration_epoch_seconds(
                    now,
                    plan.targets.len(),
                )
                .max(now + 900),
            };
            let log_suggestions = catalog_evidence::combined_for_query(
                &trace_library,
                &catalog_evidence::query_for_entry(entry),
                &catalog_trust_store_path(),
                &catalog_cache_root(),
                "registered-inventory",
            );
            let catalog_match = log_suggestions["catalog_match"].clone();
            println!(
                "{}",
                serde_json::to_string_pretty(&serde_json::json!({
                    "plan": plan,
                    "approval_preview": approval,
                    "vendor_invocation": invocation,
                    "catalog_match": catalog_match,
                    "log_suggestions": log_suggestions,
                    "file_scan": {
                        "candidates": file_report.candidates.len(),
                        "issues": file_report.issues.len(),
                        "truncated": file_report.truncated,
                        "reclaimable_bytes": wcleaner_scanner::total_reclaimable_bytes(&file_report),
                        "preview": file_report.candidates.iter().take(100).collect::<Vec<_>>(),
                        "issue_preview": file_report.issues.iter().take(20).collect::<Vec<_>>(),
                        "all_user_profiles": all_user_profiles,
                        "custom_search_locations": search_locations,
                        "search_locations": search_locations_used,
                        "skipped_search_locations": skipped_search_locations,
                        "profile_locations": profile_location_report,
                    },
                    "registry_scan": {
                        "candidates": registry_report.candidates.len(),
                        "issues": registry_report.issues.len(),
                        "truncated": registry_report.truncated,
                        "cancelled": registry_report.cancelled,
                        "preview": registry_report.candidates.iter().take(100).collect::<Vec<_>>(),
                        "issue_preview": registry_report.issues.iter().take(20).collect::<Vec<_>>(),
                    },
                    "automatic_cleanup": {
                        "target_count": automatic_cleanup_targets.len(),
                        "target_preview": automatic_cleanup_targets.iter().take(100).collect::<Vec<_>>(),
                        "target_identity_preview": automatic_cleanup_targets.iter().take(100).map(cleanup_target_identity).collect::<Vec<_>>(),
                        "manual_review_count": file_report.candidates.iter().filter(|candidate| candidate.assessment.disposition == wcleaner_core::CandidateDisposition::ManualReview).count()
                            + registry_report.candidates.iter().filter(|candidate| candidate.assessment.disposition == wcleaner_core::CandidateDisposition::ManualReview).count(),
                    },
                    "execution_enabled": false,
                    "note": "read-only plan; execution is not exposed until guided recovery and scan selection are complete"
                }))?
            );
        }
        Command::Hunter {
            command:
                HunterCommand::ResolveShortcut {
                    path,
                    inventory_fixture,
                },
        } => {
            if !path.to_lowercase().ends_with(".lnk") {
                return Err(target_invalid(
                    "shortcut resolution requires a .lnk file; use resolve-file for direct paths",
                ));
            }
            let inventory = load_desktop_install_entries_for_cli(inventory_fixture.as_ref())?;
            // The one shared filesystem-target resolution rule: the shortcut
            // target path matches inventory install locations in conservative
            // deepest-first order; an unmatched target is a safe unresolved
            // state, never a guess by name. Every candidate is emitted.
            let identity = wcleaner_windows::resolve_hunter_path_target(
                &path,
                wcleaner_windows::HunterTargetKind::DesktopShortcut,
                &inventory,
            )
            .map_err(|error| target_invalid(format!("shortcut resolution failed: {error}")))?;
            let best = identity.install_matches.first();
            print_operation_output(&serde_json::json!({
                "shortcut": path,
                "resolved": identity.shortcut,
                "inventory_match": best.map(|entry| serde_json::json!({
                    "stable_id": entry.stable_id,
                    "display_name": entry.display_name,
                    "install_location": entry.install_location,
                })),
                "ambiguous_candidates": identity.install_matches.len().saturating_sub(1),
                "resolution_state": identity.resolution_state,
                "candidates": identity.install_matches.iter().map(|entry| serde_json::json!({
                    "stable_id": entry.stable_id,
                    "display_name": entry.display_name,
                    "install_location": entry.install_location,
                })).collect::<Vec<_>>(),
                "note": "identity derives only from the resolved target path; shortcut display names are never used for matching",
            }))?;
        }
        Command::Hunter {
            command:
                HunterCommand::ResolveFile {
                    path,
                    inventory_fixture,
                },
        } => {
            // A dropped file resolves to identity through its own path, or —
            // for .lnk drops — through the shortcut target, through the one
            // shared filesystem-target resolution rule the picker itself uses.
            // Everything else is a safe unresolved state; file names never
            // participate in matching.
            let inventory = load_desktop_install_entries_for_cli(inventory_fixture.as_ref())?;
            let identity = wcleaner_windows::resolve_hunter_path_target(
                &path,
                wcleaner_windows::HunterTargetKind::DroppedFile,
                &inventory,
            )
            .map_err(|error| {
                if error == "hunter filesystem target does not exist" {
                    target_invalid("dropped file does not exist")
                } else {
                    target_invalid(format!("shortcut resolution failed: {error}"))
                }
            })?;
            let best = identity.install_matches.first();
            print_operation_output(&serde_json::json!({
                "dropped": path,
                "target": identity.target_path,
                "inventory_match": best.map(|entry| serde_json::json!({
                    "stable_id": entry.stable_id,
                    "display_name": entry.display_name,
                    "install_location": entry.install_location,
                })),
                "ambiguous_candidates": identity.install_matches.len().saturating_sub(1),
                "resolution_state": identity.resolution_state,
                "candidates": identity.install_matches.iter().map(|entry| serde_json::json!({
                    "stable_id": entry.stable_id,
                    "display_name": entry.display_name,
                    "install_location": entry.install_location,
                })).collect::<Vec<_>>(),
            }))?;
        }
        Command::Hunter {
            command: HunterCommand::Windows,
        } => {
            let entries = wcleaner_windows::discover_desktop_installs()?;
            let windows = wcleaner_windows::enumerate_hunter_window_identities(&entries);
            println!("{}", serde_json::to_string_pretty(&windows)?);
        }
        Command::Hunter {
            command:
                HunterCommand::Close {
                    pid,
                    approve,
                    database,
                },
        } => {
            if !approve {
                return Err(approval_required(
                    "hunter close requires --approve after reviewing process details and the live window identity",
                ));
            }
            let windows = wcleaner_windows::enumerate_hunter_window_identities(&[]);
            let matching_windows = windows
                .iter()
                .filter(|window| window.process_id == pid)
                .cloned()
                .collect::<Vec<_>>();
            if matching_windows.is_empty() {
                return Err(target_invalid(format!(
                    "hunter process id does not identify a live visible window: {pid}"
                )));
            }
            let details = wcleaner_windows::process_details(pid)
                .map_err(anyhow::Error::msg)?
                .ok_or_else(|| target_invalid(format!("process id {pid} was not found")))?;
            let identity = wcleaner_windows::process_identity(pid).ok_or_else(|| {
                target_invalid(format!("process identity is unavailable for pid {pid}"))
            })?;
            if let Some(wmi_path) = details.executable_path.as_deref()
                && wcleaner_core::normalize_path(wmi_path)
                    != wcleaner_core::normalize_path(&identity.executable_path)
            {
                return Err(target_invalid(
                    "process executable path differs between live identity sources",
                ));
            }
            if wcleaner_windows::process_is_critical_system(&identity.executable_path) {
                return Err(blocked_by_state(format!(
                    "critical Windows process termination is protected: {}",
                    identity.executable_path
                )));
            }
            if details
                .creation_filetime
                .is_some_and(|creation| creation != identity.creation_filetime)
            {
                return Err(target_invalid(
                    "process creation identity differs between live identity sources",
                ));
            }
            let target = wcleaner_core::CleanupTarget::ProcessTermination {
                process_id: pid,
                executable_path: identity.executable_path.clone(),
                creation_filetime: identity.creation_filetime,
            };
            let report = execute_privileged_file_targets(
                wcleaner_core::Module::HunterMode,
                vec![target],
                &database,
                "hunter-close",
                wcleaner_core::AccountScope::CurrentUser,
            )?;
            println!(
                "{}",
                serde_json::to_string_pretty(&serde_json::json!({
                    "process": details,
                    "windows": matching_windows,
                    "execution": report,
                    "irreversible": true,
                    "recoverable_backup_created": false,
                }))?
            );
        }
        Command::Hunter {
            command: HunterCommand::ProcessDetails { pid },
        } => {
            let details = wcleaner_windows::process_details(pid)
                .map_err(anyhow::Error::msg)?
                .ok_or_else(|| target_invalid(format!("process id {pid} was not found")))?;
            println!("{}", serde_json::to_string_pretty(&details)?);
        }
        Command::Hunter {
            command:
                HunterCommand::Uninstall {
                    pid,
                    stable_id,
                    approve,
                    forced_msi,
                    allow_restore_point_unavailable,
                    allow_unsigned_uninstaller,
                    database,
                },
        } => {
            if !approve {
                return Err(approval_required(
                    "hunter uninstall requires --approve after reviewing the live window identity",
                ));
            }
            let entries = wcleaner_windows::discover_desktop_installs()?;
            let windows = wcleaner_windows::enumerate_hunter_window_identities(&entries);
            let (stable_id, matching_windows) = wcleaner_engine::hunter::resolve_hunter_stable_id(
                &windows,
                pid,
                stable_id.as_deref(),
            )
            .map_err(target_invalid)?;
            let output = execute_vendor_uninstall_batch(
                &entries,
                std::slice::from_ref(&stable_id),
                &database,
                approve,
                VendorBatchOptions {
                    forced_msi,
                    prefer_quiet: false,
                    interactive_fallback: false,
                    allow_restore_point_unavailable,
                    allow_unsigned_uninstaller,
                },
            )?;
            println!(
                "{}",
                serde_json::to_string_pretty(&serde_json::json!({
                    "hunter": {
                        "pid": pid,
                        "stable_id": stable_id,
                        "windows": matching_windows,
                    },
                    "execution": output,
                }))?
            );
        }
        Command::Inventory {
            command: InventoryCommand::ProfileLocations,
        } => {
            let report = wcleaner_windows::all_user_profile_search_locations();
            println!("{}", serde_json::to_string_pretty(&report)?);
        }
        Command::Inventory {
            command:
                InventoryCommand::Rename {
                    stable_id,
                    new_name,
                    approve,
                    database,
                },
        } => {
            if !approve {
                return Err(approval_required(
                    "listing rename requires --approve after reviewing that only the registry DisplayName changes; the program is NOT modified",
                ));
            }
            if new_name.is_empty()
                || new_name.len() > 1024
                || new_name.chars().any(|character| character.is_control())
            {
                return Err(target_invalid(
                    "new display name is empty, too long, or contains control characters",
                ));
            }
            let entries = wcleaner_windows::discover_desktop_installs()?;
            let matches = entries
                .iter()
                .filter(|entry| entry.stable_id == stable_id)
                .collect::<Vec<_>>();
            if matches.len() != 1 {
                return Err(target_invalid(format!(
                    "stable install ID must resolve to exactly one entry, found {}",
                    matches.len()
                )));
            }
            let entry = matches[0];
            if entry.system_component {
                return Err(target_invalid(format!(
                    "install entry {stable_id} is a system component; listing rename is refused"
                )));
            }
            let registry_key = entry.registry_key.clone().ok_or_else(|| {
                target_invalid(format!(
                    "install entry {stable_id} has no registry listing key to rename"
                ))
            })?;
            let registry_view = entry
                .registry_view
                .clone()
                .unwrap_or(wcleaner_core::RegistryView::X64);
            let target = wcleaner_core::CleanupTarget::InstallListingRename {
                stable_id: entry.stable_id.clone(),
                expected_identity_sha256: wcleaner_core::install_entry_identity_hash(entry),
                registry_key: registry_key.clone(),
                view: registry_view,
                new_display_name: new_name.clone(),
            };
            let account_scope = entry.account_scope.clone();
            let report = execute_privileged_file_targets(
                wcleaner_core::Module::DesktopUninstall,
                vec![target],
                &database,
                "install-listing-rename",
                account_scope,
            )?;
            print_operation_output(&serde_json::json!({
                "stable_id": stable_id,
                "registry_key": registry_key,
                "new_display_name": new_name,
                "does_not_uninstall": true,
                "warning": "only the registry listing DisplayName changed; program files and registration are otherwise untouched",
                "execution": report,
            }))?;
        }
        Command::Inventory {
            command:
                InventoryCommand::Maintenance {
                    stable_id,
                    inventory_fixture,
                },
        } => {
            let (entries, fixture_document) = if let Some(path) = inventory_fixture.as_ref() {
                let document =
                    wcleaner_windows::load_desktop_install_discovery_fixture_document(path)
                        .map_err(|error| {
                            target_invalid(format!(
                                "invalid desktop install discovery fixture {}: {error}",
                                path.display()
                            ))
                        })?;
                let entries =
                    wcleaner_windows::install_entries_from_desktop_install_discovery_fixture(
                        &document,
                    )
                    .map_err(|error| {
                        target_invalid(format!(
                            "invalid desktop install discovery fixture {}: {error}",
                            path.display()
                        ))
                    })?;
                (entries, Some(document))
            } else {
                (
                    wcleaner_windows::discover_desktop_installs()
                        .map_err(|error| anyhow::anyhow!(error))?,
                    None,
                )
            };
            let matches = entries
                .iter()
                .filter(|entry| entry.stable_id == stable_id)
                .collect::<Vec<_>>();
            if matches.len() != 1 {
                return Err(target_invalid(format!(
                    "stable install ID must resolve to exactly one entry, found {}",
                    matches.len()
                )));
            }
            let entry = matches[0];
            let fixture_evidence = fixture_document.is_some();
            let metadata = if fixture_evidence {
                wcleaner_windows::ProgramDetailsMetadata::default()
            } else {
                wcleaner_windows::program_details_metadata(entry)
            };
            let change_reason = if metadata.no_modify == Some(true) {
                "vendor registration sets NoModify; change is disabled"
            } else if metadata.modify_path.is_some() {
                "registered ModifyPath is available"
            } else {
                "no registered ModifyPath; vendor change is unsupported"
            };
            let repair_base_reason = if metadata.no_repair == Some(true) {
                "vendor registration sets NoRepair; repair is disabled"
            } else if entry.kind != wcleaner_core::InstallKind::Msi {
                "entry is not a Windows Installer package"
            } else if entry.product_id.is_some() {
                "MSI product-code repair path is available"
            } else {
                "no MSI product code is registered"
            };
            let standard_removal_parse = entry.uninstall_command.as_deref().map(|command| {
                wcleaner_windows::parse_vendor_uninstall_command(command)
                    .map(|parsed| parsed.action)
            });
            let standard_removal_supported = metadata.no_remove != Some(true)
                && matches!(
                    standard_removal_parse,
                    Some(Ok(wcleaner_windows::VendorUninstallAction::Uninstall))
                );
            let standard_removal_reason = if metadata.no_remove == Some(true) {
                "vendor registration sets NoRemove".to_string()
            } else if entry.uninstall_command.is_none() {
                "no registered uninstall command".to_string()
            } else {
                match &standard_removal_parse {
                    Some(Ok(wcleaner_windows::VendorUninstallAction::Uninstall)) => {
                        "registered command has uninstall intent".to_string()
                    }
                    Some(Ok(wcleaner_windows::VendorUninstallAction::RepairOrModify)) => {
                        "registered command is a repair/modify action, not removal; use maintenance or the typed forced-MSI path after review".to_string()
                    }
                    Some(Ok(wcleaner_windows::VendorUninstallAction::Ambiguous)) => {
                        "registered Windows Installer command has ambiguous intent".to_string()
                    }
                    Some(Err(error)) => format!("registered uninstall command cannot be parsed: {error}"),
                    None => "no registered uninstall command".to_string(),
                }
            };
            let (
                msi_installations,
                msi_context_enumeration_complete,
                msi_context_enumeration_issues,
                inspection_error,
            ) = match entry.product_id.as_deref() {
                Some(product_id) => {
                    let inspection = if let Some(document) = fixture_document.as_ref() {
                        wcleaner_windows::inspect_msi_product_installations_from_fixture(
                            document, product_id,
                        )
                    } else {
                        wcleaner_windows::inspect_msi_product_installations(product_id)
                    };
                    match inspection {
                        Ok(inspection) => (
                            inspection.installations,
                            inspection.enumeration_complete,
                            inspection.enumeration_issues,
                            None,
                        ),
                        Err(error) => (Vec::new(), false, Vec::new(), Some(error.to_string())),
                    }
                }
                None => (
                    Vec::new(),
                    false,
                    Vec::new(),
                    Some("no MSI product code is registered".to_string()),
                ),
            };
            let registration_count = msi_installations.len();
            let context_enumeration_trustworthy =
                inspection_error.is_none() && msi_context_enumeration_complete;
            let exact_context_resolution =
                context_enumeration_trustworthy && registration_count == 1;
            let current_user_sid = fixture_document
                .as_ref()
                .and_then(|document| document.execution_user_sid.clone())
                .or_else(wcleaner_windows::current_user_sid);
            let foreign_user_context = registration_count == 1
                && msi_installations.first().is_some_and(|installation| {
                    !wcleaner_windows::msi_installation_matches_execution_user(
                        installation,
                        current_user_sid.as_deref(),
                    )
                });
            let missing_cached_packages = msi_installations
                .iter()
                .filter(|installation| installation.local_package_exists == Some(false))
                .count();
            let unknown_cached_packages = msi_installations
                .iter()
                .filter(|installation| installation.local_package_exists.is_none())
                .count();
            let repair_supported = metadata.no_repair != Some(true)
                && entry.kind == wcleaner_core::InstallKind::Msi
                && entry.product_id.is_some()
                && exact_context_resolution
                && registration_count == 1
                && !foreign_user_context;
            let repair_reason = if metadata.no_repair == Some(true)
                || entry.kind != wcleaner_core::InstallKind::Msi
                || entry.product_id.is_none()
            {
                repair_base_reason
            } else if !context_enumeration_trustworthy {
                "Windows Installer context resolution is incomplete; exact machine/user repair availability cannot be trusted"
            } else if registration_count == 0 {
                "MSI product code is not enumerated in an install context; repair cannot be trusted as available"
            } else if registration_count > 1 {
                "multiple install contexts carry this product; product-code repair is ambiguous without exact context resolution"
            } else if foreign_user_context {
                "the only enumerated install context belongs to a different user; exact context-specific repair execution is required"
            } else if missing_cached_packages > 0 {
                "MSI product-code repair path is available, but cached installer evidence is missing; original vendor media may be required"
            } else if unknown_cached_packages > 0 {
                "MSI product-code repair path is available, but cached installer evidence is unavailable or unreadable"
            } else {
                repair_base_reason
            };
            let forced_msi_supported = entry.kind == wcleaner_core::InstallKind::Msi
                && entry.product_id.is_some()
                && exact_context_resolution
                && registration_count == 1
                && !foreign_user_context;
            let forced_msi_reason = if forced_msi_supported && missing_cached_packages > 0 {
                "typed non-interactive recovery path is available after explicit approval, but missing cached-installer evidence means removal may require original vendor media or fail with package evidence"
            } else if forced_msi_supported && unknown_cached_packages > 0 {
                "typed non-interactive recovery path is available after explicit approval, but cached installer evidence is unavailable or unreadable"
            } else if forced_msi_supported {
                "typed non-interactive recovery path is available after explicit approval"
            } else if entry.kind == wcleaner_core::InstallKind::Msi
                && entry.product_id.is_some()
                && inspection_error.is_some()
            {
                "MSI product context inspection failed; exact context-specific execution is required before removal"
            } else if entry.kind == wcleaner_core::InstallKind::Msi
                && entry.product_id.is_some()
                && !msi_context_enumeration_complete
            {
                "Windows Installer context enumeration is incomplete; exact machine/user context resolution is required before removal"
            } else if entry.kind == wcleaner_core::InstallKind::Msi
                && entry.product_id.is_some()
                && foreign_user_context
            {
                "the only enumerated install context belongs to a different user; exact context-specific execution is required before removal"
            } else if entry.kind == wcleaner_core::InstallKind::Msi
                && entry.product_id.is_some()
                && registration_count > 1
            {
                "multiple install contexts carry this product; exact context-specific execution is required before removal"
            } else if entry.kind == wcleaner_core::InstallKind::Msi && entry.product_id.is_some() {
                "product code is valid but not enumerated in an install context"
            } else {
                "requires a Windows Installer entry with a product code"
            };
            let mut recovery_options = Vec::new();
            if inspection_error.is_some() {
                recovery_options.push(
                    "refresh inventory and resolve a valid machine/user MSI product context before maintenance".to_string(),
                );
            }
            if !msi_context_enumeration_complete && inspection_error.is_none() {
                recovery_options.push(
                    "Windows Installer context enumeration is incomplete; retry with sufficient privilege for cross-user evidence or service the exact owning user context instead of guessing".to_string(),
                );
            }
            if context_enumeration_trustworthy
                && registration_count == 0
                && entry.kind == wcleaner_core::InstallKind::Msi
            {
                recovery_options.push(
                    "the product is not enumerated in an install context; forced msiexec removal is likely to fail with product-not-installed evidence rather than success".to_string(),
                );
            }
            if registration_count > 1 {
                recovery_options.push(
                    "multiple install contexts carry this product; resolve the exact machine/owning-user context instead of guessing".to_string(),
                );
            }
            if exact_context_resolution && foreign_user_context {
                recovery_options.push(
                    "the product resolves to a different user's install context; use a vendor-supported path in that user's context instead of guessing".to_string(),
                );
            }
            if missing_cached_packages > 0 {
                recovery_options.push(
                    "cached installer package evidence is missing; use original vendor media or a reviewed forced-scan recovery path, and never treat hiding the listing as removal".to_string(),
                );
            }
            if unknown_cached_packages > 0 {
                recovery_options.push(
                    "cached installer package evidence is unavailable or unreadable; validate access before relying on repair".to_string(),
                );
            }
            if recovery_options.is_empty() {
                recovery_options.push(
                    "use the supported vendor change/repair path first; use forced scan/removal only after explicit review and backup".to_string(),
                );
            }
            let forced_msi_invocation = if forced_msi_supported {
                wcleaner_windows::resolve_forced_msi_uninstall_invocation(
                    &entries,
                    &entry.stable_id,
                )
                .ok()
            } else {
                None
            };
            print_operation_output(&serde_json::json!({
                "stable_id": stable_id,
                "display_name": entry.display_name,
                "kind": entry.kind,
                "account_scope": entry.account_scope,
                "product_id": entry.product_id,
                "read_only": true,
                "mutation_enabled": false,
                "evidence_source": if fixture_evidence { "discovery_fixture" } else { "live_windows_installer" },
                "msi_installations": msi_installations,
                "msi_registration_count": registration_count,
                "msi_context_enumeration_complete": msi_context_enumeration_complete,
                "msi_context_enumeration_issues": msi_context_enumeration_issues,
                "exact_context_resolution": exact_context_resolution,
                "multiple_install_contexts": registration_count > 1,
                "foreign_user_context": foreign_user_context,
                "missing_cached_packages": missing_cached_packages,
                "unknown_cached_packages": unknown_cached_packages,
                "inspection_error": inspection_error,
                "actions": {
                    "change": {
                        "supported": metadata.no_modify != Some(true) && metadata.modify_path.is_some(),
                        "reason": change_reason,
                        "command": metadata.modify_path,
                    },
                    "repair": {
                        "supported": repair_supported,
                        "reason": repair_reason,
                        "command": entry.product_id.as_ref().map(|product| format!("msiexec.exe /f {product}")),
                    },
                    "standard_removal": {
                        "supported": standard_removal_supported,
                        "reason": standard_removal_reason,
                        "command": entry.uninstall_command,
                    },
                    "forced_msi_removal": {
                        "supported": forced_msi_supported,
                        "reason": forced_msi_reason,
                        "invocation": forced_msi_invocation,
                        "non_interactive": true,
                        "norestart": true,
                        "shared_component_handling": "deferred to Windows Installer; WCleaner does not directly delete MSI component files in this path",
                    }
                },
                "recovery_options": recovery_options,
                "safety_note": "this inspection is read-only; hiding or removing a listing is never represented as uninstalling the product or as evidence that shared MSI components were preserved",
            }))?;
        }
        Command::Inventory {
            command: InventoryCommand::Change { stable_id, launch },
        } => {
            let entries = wcleaner_windows::discover_desktop_installs()?;
            let matches = entries
                .iter()
                .filter(|entry| entry.stable_id == stable_id)
                .collect::<Vec<_>>();
            if matches.len() != 1 {
                return Err(target_invalid(format!(
                    "stable install ID must resolve to exactly one entry, found {}",
                    matches.len()
                )));
            }
            let entry = matches[0];
            let metadata = wcleaner_windows::program_details_metadata(entry);
            if metadata.no_modify == Some(true) {
                return Err(target_invalid(format!(
                    "install entry {stable_id} is marked NoModify; change is disabled by the vendor"
                )));
            }
            let modify_path = metadata.modify_path.clone().ok_or_else(|| {
                target_invalid(format!(
                    "install entry {stable_id} has no ModifyPath; change is unsupported"
                ))
            })?;
            let parsed = wcleaner_windows::validate_vendor_maintenance_command(&modify_path)
                .map_err(target_invalid)?;
            let launched_pid = if launch {
                Some(
                    wcleaner_windows::launch_vendor_maintenance_program(
                        &parsed.program,
                        &parsed.arguments,
                    )
                    .map_err(|error| anyhow::anyhow!(error))?,
                )
            } else {
                None
            };
            print_operation_output(&serde_json::json!({
                "stable_id": stable_id,
                "display_name": entry.display_name,
                "modify_path": modify_path,
                "program": parsed.program,
                "arguments": parsed.arguments,
                "launch_consent_required": true,
                "launched": launch,
                "launched_pid": launched_pid,
                "unelevated_vendor_flow": true,
                "note": "the vendor program controls its own elevation and modification flow",
            }))?;
        }
        Command::Inventory {
            command: InventoryCommand::Repair { stable_id, launch },
        } => {
            let entries = wcleaner_windows::discover_desktop_installs()?;
            let matches = entries
                .iter()
                .filter(|entry| entry.stable_id == stable_id)
                .collect::<Vec<_>>();
            if matches.len() != 1 {
                return Err(target_invalid(format!(
                    "stable install ID must resolve to exactly one entry, found {}",
                    matches.len()
                )));
            }
            let entry = matches[0];
            let metadata = wcleaner_windows::program_details_metadata(entry);
            if metadata.no_repair == Some(true) {
                return Err(target_invalid(format!(
                    "install entry {stable_id} is marked NoRepair; repair is disabled by the vendor"
                )));
            }
            if metadata.windows_installer != Some(true) {
                return Err(target_invalid(format!(
                    "install entry {stable_id} is not a Windows Installer package; automatic repair is unsupported"
                )));
            }
            let product_id = entry.product_id.clone().ok_or_else(|| {
                target_invalid(format!(
                    "install entry {stable_id} has no product ID for MSI repair"
                ))
            })?;
            let command = format!("msiexec.exe /f {product_id}");
            let parsed = wcleaner_windows::validate_vendor_maintenance_command(&command)
                .map_err(target_invalid)?;
            let launched_pid = if launch {
                Some(
                    wcleaner_windows::launch_vendor_maintenance_program(
                        &parsed.program,
                        &parsed.arguments,
                    )
                    .map_err(|error| anyhow::anyhow!(error))?,
                )
            } else {
                None
            };
            print_operation_output(&serde_json::json!({
                "stable_id": stable_id,
                "display_name": entry.display_name,
                "repair_command": command,
                "program": parsed.program,
                "arguments": parsed.arguments,
                "launch_consent_required": true,
                "launched": launch,
                "launched_pid": launched_pid,
                "unelevated_vendor_flow": true,
                "note": "the vendor program controls its own elevation and repair flow",
            }))?;
        }
        Command::Inventory {
            command:
                InventoryCommand::RemoveListEntry {
                    stable_id,
                    approve,
                    database,
                },
        } => {
            if !approve {
                return Err(approval_required(
                    "listing removal requires --approve after reviewing that only the registry listing is removed; the program is NOT uninstalled",
                ));
            }
            let entries = wcleaner_windows::discover_desktop_installs()?;
            let matches = entries
                .iter()
                .filter(|entry| entry.stable_id == stable_id)
                .collect::<Vec<_>>();
            if matches.len() != 1 {
                return Err(target_invalid(format!(
                    "stable install ID must resolve to exactly one entry, found {}",
                    matches.len()
                )));
            }
            let entry = matches[0];
            if entry.system_component {
                return Err(target_invalid(format!(
                    "install entry {stable_id} is a system component; listing removal is refused"
                )));
            }
            let registry_key = entry.registry_key.clone().ok_or_else(|| {
                target_invalid(format!(
                    "install entry {stable_id} has no registry listing key to remove"
                ))
            })?;
            let registry_view = entry
                .registry_view
                .clone()
                .unwrap_or(wcleaner_core::RegistryView::X64);
            let target = wcleaner_core::CleanupTarget::InstallListingRemoval {
                stable_id: entry.stable_id.clone(),
                expected_identity_sha256: wcleaner_core::install_entry_identity_hash(entry),
                registry_key: registry_key.clone(),
                view: registry_view,
            };
            let account_scope = entry.account_scope.clone();
            let display_name = entry.display_name.clone();
            let report = execute_privileged_file_targets(
                wcleaner_core::Module::DesktopUninstall,
                vec![target],
                &database,
                "install-listing-removal",
                account_scope,
            )?;
            print_operation_output(&serde_json::json!({
                "stable_id": stable_id,
                "display_name": display_name,
                "registry_key": registry_key,
                "does_not_uninstall": true,
                "warning": "only the registry listing was removed; program files remain installed and the vendor uninstaller was not run",
                "execution": report,
            }))?;
        }
        Command::Inventory {
            command: InventoryCommand::Details { stable_id },
        } => {
            let entries = wcleaner_windows::discover_desktop_installs()?;
            let matches = entries
                .iter()
                .filter(|entry| entry.stable_id == stable_id)
                .collect::<Vec<_>>();
            if matches.len() != 1 {
                return Err(target_invalid(format!(
                    "stable install ID must resolve to exactly one entry, found {}",
                    matches.len()
                )));
            }
            let entry = matches[0];
            println!(
                "{}",
                serde_json::to_string_pretty(&serde_json::json!({
                    "entry": entry,
                    "identity_sha256": wcleaner_core::install_entry_identity_hash(entry),
                    "program_metadata": wcleaner_windows::program_details_metadata(entry),
                    "file_scan_roots": wcleaner_windows::file_scan_roots_for_install(entry),
                    "registry_scan_roots": wcleaner_windows::registry_scan_roots_for_install(entry),
                    "vendor_uninstall": wcleaner_windows::resolve_vendor_uninstall_invocation(&entries, &entry.stable_id).ok(),
                    "read_only": true
                }))?
            );
        }
        Command::Inventory {
            command:
                InventoryCommand::List {
                    include_hidden,
                    match_patterns,
                    match_name_patterns,
                    install_location,
                    uninstall_command,
                    interactive_page,
                    page_size,
                    offset,
                    limit,
                    format,
                    inventory_fixture,
                },
        } => {
            let entries = load_desktop_install_entries_for_cli(inventory_fixture.as_ref())?;
            let compiled_match = CompiledWildcardPatterns::new(&match_patterns);
            let compiled_name = CompiledWildcardPatterns::new(&match_name_patterns);
            let selected: Vec<_> = entries
                .iter()
                .filter(|entry| include_hidden || !entry.hidden)
                .filter(|entry| inventory_matches(entry, &compiled_match))
                .filter(|entry| inventory_name_matches(entry, &compiled_name))
                .skip(offset)
                .take(limit.unwrap_or(usize::MAX))
                .collect();
            match format {
                Some(InventoryOutputFormat::Json) => {
                    eprintln!("{}", wcleaner_exporters::MACHINE_INVENTORY_JSON_WARNING);
                    let owned: Vec<_> = selected.iter().map(|entry| (*entry).clone()).collect();
                    println!(
                        "{}",
                        wcleaner_exporters::export_inventory_machine_json(&owned)
                    );
                }
                Some(other) => {
                    let owned: Vec<_> = selected.iter().map(|entry| (*entry).clone()).collect();
                    let contents = render_inventory(&owned, &other, false)?;
                    println!("{contents}");
                }
                None => {
                    let lines = selected
                        .iter()
                        .map(|entry| {
                            let mut fields = vec![
                                entry.stable_id.as_str(),
                                entry.display_name.as_str(),
                                entry.version.as_deref().unwrap_or(""),
                                entry.publisher.as_deref().unwrap_or(""),
                            ];
                            if install_location {
                                fields.push(entry.install_location.as_deref().unwrap_or(""));
                            }
                            if uninstall_command {
                                fields.push(entry.uninstall_command.as_deref().unwrap_or(""));
                            }
                            fields
                                .into_iter()
                                .map(wcleaner_exporters::sanitize_text_cell)
                                .collect::<Vec<_>>()
                                .join("\t")
                        })
                        .collect::<Vec<_>>();
                    if interactive_page {
                        let page_size = page_size.max(1);
                        for (page_index, page) in lines.chunks(page_size).enumerate() {
                            for line in page {
                                println!("{line}");
                            }
                            if (page_index + 1) * page_size < lines.len() {
                                println!("-- Press Enter for next page --");
                                let mut input = String::new();
                                std::io::stdin().read_line(&mut input)?;
                            }
                        }
                    } else {
                        for line in lines {
                            println!("{line}");
                        }
                    }
                }
            }
        }
        Command::Inventory {
            command:
                InventoryCommand::Export {
                    include_hidden,
                    include_private_details,
                    format,
                    output,
                    match_patterns,
                    offset,
                    limit,
                    inventory_fixture,
                },
        } => {
            let compiled_match = CompiledWildcardPatterns::new(&match_patterns);
            let entries = load_desktop_install_entries_for_cli(inventory_fixture.as_ref())?
                .into_iter()
                .filter(|entry| include_hidden || !entry.hidden)
                .filter(|entry| inventory_matches(entry, &compiled_match))
                .skip(offset)
                .take(limit.unwrap_or(usize::MAX))
                .collect::<Vec<_>>();
            let table = match format {
                InventoryOutputFormat::Json => None,
                InventoryOutputFormat::Txt => Some(wcleaner_exporters::InventoryExportFormat::Txt),
                InventoryOutputFormat::Html => {
                    Some(wcleaner_exporters::InventoryExportFormat::Html)
                }
                InventoryOutputFormat::Xls => Some(wcleaner_exporters::InventoryExportFormat::Xls),
                InventoryOutputFormat::Csv => Some(wcleaner_exporters::InventoryExportFormat::Csv),
            };
            if let Some(table) = table {
                let written = if include_private_details {
                    wcleaner_exporters::write_inventory_details_report(
                        &output,
                        entries.iter(),
                        table,
                    )
                } else {
                    wcleaner_exporters::write_inventory_entries_report(
                        &output,
                        entries.iter(),
                        table,
                    )
                };
                written.with_context(|| {
                    format!("failed to create new inventory report {}", output.display())
                })?;
            } else {
                let contents = render_inventory(&entries, &format, include_private_details)?;
                wcleaner_exporters::write_new_report(&output, &contents).with_context(|| {
                    format!("failed to create new inventory report {}", output.display())
                })?;
            }
            let json_warning = (matches!(format, InventoryOutputFormat::Json)
                && include_private_details)
                .then_some(wcleaner_exporters::MACHINE_INVENTORY_JSON_WARNING);
            if json_warning.is_some() {
                eprintln!("{}", wcleaner_exporters::MACHINE_INVENTORY_JSON_WARNING);
            }
            print_operation_output(&serde_json::json!({
                "status": "exported",
                "format": match format {
                    InventoryOutputFormat::Json => "json",
                    InventoryOutputFormat::Txt => "txt",
                    InventoryOutputFormat::Html => "html",
                    InventoryOutputFormat::Xls => "xls",
                    InventoryOutputFormat::Csv => "csv",
                },
                "json_profile": match format {
                    InventoryOutputFormat::Json if include_private_details => Some("machine-use"),
                    InventoryOutputFormat::Json => Some("shareable"),
                    _ => None,
                },
                "warning": json_warning,
                "output": output.display().to_string(),
                "entries": entries.len(),
            }))?;
        }
        Command::Browser {
            command:
                BrowserCommand::HistoryScan {
                    max_depth,
                    max_entries,
                },
        } => {
            let cancel_requested = cli_cancellation_token()?;
            let roots = wcleaner_windows::browser_profile_roots_for_current_user();
            let mut categories = Vec::new();
            for root in roots {
                let running_processes = wcleaner_windows::browser_processes_running(&root.browser);
                let running_process_ids = running_processes
                    .iter()
                    .map(|process| process.process_id)
                    .collect::<Vec<_>>();
                let browser_running = !running_processes.is_empty();
                let category_names = match root.browser {
                    wcleaner_browser::BrowserKind::Chrome
                    | wcleaner_browser::BrowserKind::Edge
                    | wcleaner_browser::BrowserKind::Opera => vec![
                        "history",
                        "cookies",
                        "cache",
                        "code-cache",
                        "local-storage",
                        "session-storage",
                    ],
                    wcleaner_browser::BrowserKind::Firefox => vec!["history", "cookies", "cache"],
                    wcleaner_browser::BrowserKind::InternetExplorer => vec![],
                };
                for category in category_names {
                    let path =
                        match wcleaner_windows::browser_privacy_category_path(&root, category) {
                            Ok(path) => path,
                            Err(error) => {
                                categories.push(serde_json::json!({
                                    "browser": root.browser,
                                    "profile_id": root.profile_id,
                                    "profile_name": root.profile_name,
                                    "category": category,
                                    "unsupported": true,
                                    "issues": [error],
                                    "read_only": true,
                                    "browser_running": browser_running,
                                    "running_process_ids": running_process_ids,
                                    "delete_blocked_when_running": browser_running
                                }));
                                continue;
                            }
                        };
                    if !path.exists() {
                        continue;
                    }
                    let exact_targets =
                        match wcleaner_windows::browser_privacy_category_cleanup_targets(
                            &root, category, &path,
                        ) {
                            Ok(targets) => targets,
                            Err(error) => {
                                categories.push(serde_json::json!({
                                    "browser": root.browser,
                                    "profile_id": root.profile_id,
                                    "profile_name": root.profile_name,
                                    "category": category,
                                    "path": path,
                                    "unsupported": true,
                                    "issues": [error],
                                    "read_only": true,
                                    "browser_running": browser_running,
                                    "running_process_ids": running_process_ids,
                                    "delete_blocked_when_running": browser_running
                                }));
                                continue;
                            }
                        };
                    let category_root = wcleaner_core::normalize_path(&path.to_string_lossy());
                    let category_root_prefix = format!("{category_root}\\");
                    let mut scan_roots = vec![wcleaner_scanner::FileScanRoot::owned_install_path(
                        &path,
                        "browser privacy data category",
                    )];
                    for target_path in exact_targets.iter().filter_map(|target| match target {
                        wcleaner_core::CleanupTarget::File { path }
                        | wcleaner_core::CleanupTarget::Directory { path } => Some(path),
                        _ => None,
                    }) {
                        let normalized = wcleaner_core::normalize_path(target_path);
                        if normalized != category_root
                            && !normalized.starts_with(&category_root_prefix)
                        {
                            scan_roots.push(wcleaner_scanner::FileScanRoot::owned_install_path(
                                target_path,
                                "browser privacy data category",
                            ));
                        }
                    }
                    let report =
                        wcleaner_scanner::scan_file_roots(&wcleaner_scanner::FileScanOptions {
                            roots: scan_roots,
                            intensity: wcleaner_core::ScanIntensity::Safe,
                            custom_exclusions: vec![],
                            max_depth,
                            max_entries,
                            cancel_after_entries: None,
                            cancel_requested: Some(cancel_requested.clone()),
                        });
                    categories.push(serde_json::json!({
                        "browser": root.browser,
                        "profile_id": root.profile_id,
                        "profile_name": root.profile_name,
                        "category": category,
                        "path": path,
                        "logical_bytes": report.candidates.iter().map(|candidate| candidate.logical_bytes).sum::<u64>(),
                        "reclaimable_bytes": wcleaner_scanner::total_reclaimable_bytes(&report),
                        "entries": report.candidates.len(),
                        "approval_fingerprint": cleanup_target_set_fingerprint(&exact_targets),
                        "approved_target_count": exact_targets.len(),
                        "issues": report.issues,
                        "truncated": report.truncated,
                        "cancelled": report.cancelled,
                        "content_enumerated": true,
                        "read_only": true,
                        "browser_running": browser_running,
                        "running_process_ids": running_process_ids,
                        "delete_blocked_when_running": browser_running
                    }));
                }
            }
            print_operation_output(&categories)?;
        }
        Command::Browser {
            command:
                BrowserCommand::Clean {
                    browser,
                    profile_id,
                    category,
                    database,
                    approve,
                    approval_fingerprint,
                },
        } => {
            if !approve {
                return Err(approval_required(
                    "browser privacy cleanup requires --approve after reviewing the exact category",
                ));
            }
            let now = std::time::SystemTime::now()
                .duration_since(std::time::UNIX_EPOCH)?
                .as_secs();
            let (plan, preview_targets) = wcleaner_engine::browser::plan_browser_category_cleanup(
                &browser,
                &profile_id,
                &category,
                "cli-browser-clean",
                now,
            )
            .map_err(|error| {
                let message = error.as_str();
                if message.starts_with("browser/profile must resolve")
                    || message.starts_with("unsupported")
                {
                    target_invalid(error)
                } else if message.starts_with("browser cleanup is blocked") {
                    blocked_by_state(error)
                } else {
                    anyhow::anyhow!(error)
                }
            })?;
            require_reviewed_target_set(
                &preview_targets,
                &approval_fingerprint,
                "browser privacy cleanup",
            )?;
            let approval = wcleaner_core::Approval {
                operation_id: plan.id.clone(),
                plan_fingerprint: plan.fingerprint(),
                account_scope: plan.account_scope.clone(),
                granted_by_sid: plan.requested_by_sid.clone(),
                expires_epoch_seconds: wcleaner_core::approval_expiration_epoch_seconds(
                    now,
                    plan.targets.len(),
                ),
            };
            let mut executor = connect_elevated_executor(&plan, &approval, now)?;
            let roots = wcleaner_windows::browser_profile_roots_for_current_user();
            let browser_kind = roots
                .iter()
                .find(|root| {
                    format!("{:?}", root.browser).eq_ignore_ascii_case(&browser)
                        && root.profile_id == profile_id
                })
                .map(|root| root.browser.clone());
            if let Some(browser_kind) = browser_kind {
                let running = wcleaner_windows::browser_processes_running(&browser_kind);
                if !running.is_empty() {
                    return Err(blocked_by_state(
                        "browser started before cleanup; operation was not executed",
                    ));
                }
            }
            let mut store = wcleaner_storage::Store::open(&database)?;
            let cancellation = cli_cancellation_token()?;
            let report = wcleaner_engine::execute_plan(
                &mut store,
                &plan,
                &approval,
                &mut executor,
                &mut || cancellation.load(std::sync::atomic::Ordering::Relaxed),
                now,
            )?;
            print_operation_output(&report)?;
        }
        Command::Browser {
            command:
                BrowserCommand::ExtensionRemove {
                    stable_id,
                    extension_name,
                    browser,
                    profile,
                    default_profile,
                    approve,
                    database,
                },
        } => {
            if !approve {
                return Err(approval_required(
                    "extension removal requires --approve after reviewing the exact extension, profile, and isolation guarantees",
                ));
            }
            let roots = wcleaner_windows::browser_profile_roots_for_current_user();
            let report = wcleaner_windows::browser_inventory_for_roots(&roots);
            let extensions = resolve_browser_extension_selections(
                &report,
                &roots,
                &stable_id,
                &extension_name,
                browser.as_deref(),
                profile.as_deref(),
                default_profile,
            )?;
            if extensions
                .iter()
                .any(|extension| extension.browser != wcleaner_browser::BrowserKind::Firefox)
            {
                return Err(target_invalid(
                    "only Firefox extension removal is currently supported; Chromium Secure Preferences is tamper-signed, package-backed Edge uninstall is not implemented, and IE removal is unvalidated",
                ));
            }
            if extensions
                .iter()
                .any(|extension| extension.managed_or_policy)
            {
                return Err(target_invalid(
                    "one or more extensions are managed or policy-controlled; removal is refused",
                ));
            }
            let running = wcleaner_windows::try_browser_processes_running(
                &wcleaner_browser::BrowserKind::Firefox,
            )
            .map_err(|error| {
                blocked_by_state(format!(
                    "firefox running-process state is unavailable; removal is refused: {error}"
                ))
            })?;
            if !running.is_empty() {
                return Err(blocked_by_state(format!(
                    "firefox is running in {} process(es); close it before extension removal",
                    running.len()
                )));
            }
            let targets = firefox_extension_cleanup_targets(&extensions, &roots)?;
            let report = execute_privileged_file_targets(
                wcleaner_core::Module::BrowserExtensions,
                targets,
                &database,
                "firefox-extension-removal",
                wcleaner_core::AccountScope::CurrentUser,
            )?;
            let removal_details = match firefox_extension_removal_details(
                &database,
                &report.operation_id,
            ) {
                Ok(details) if !details.is_empty() => serde_json::json!({
                    "status": "recorded",
                    "details": details,
                }),
                Ok(_) => serde_json::json!({
                    "status": "unavailable",
                    "detail": "no completed firefox_extension_removal worker payload was found in local history"
                }),
                Err(error) => serde_json::json!({
                    "status": "unavailable",
                    "error": error.to_string(),
                }),
            };
            let single = extensions.first().filter(|_| extensions.len() == 1);
            print_operation_output(&serde_json::json!({
                "stable_id": single.map(|extension| extension.stable_id.clone()),
                "stable_ids": extensions.iter().map(|extension| extension.stable_id.clone()).collect::<Vec<_>>(),
                "extension_id": single.map(|extension| extension.extension_id.clone()),
                "extension_ids": extensions.iter().map(|extension| extension.extension_id.clone()).collect::<Vec<_>>(),
                "profile_id": single.map(|extension| extension.profile_id.clone()),
                "profile_ids": extensions.iter().map(|extension| extension.profile_id.clone()).collect::<Vec<_>>(),
                "extension_count": extensions.len(),
                "profile_isolation": "only the exact approved profile records and payload paths are in scope; other profiles and extensions are unchanged",
                "execution": report,
                "removal_results": removal_details,
            }))?;
        }
        Command::Browser {
            command:
                BrowserCommand::ExtensionPlan {
                    stable_id,
                    extension_name,
                    browser,
                    profile,
                    default_profile,
                },
        } => {
            let roots = wcleaner_windows::browser_profile_roots_for_current_user();
            let report = wcleaner_windows::browser_inventory_for_roots(&roots);
            let extensions = resolve_browser_extension_selections(
                &report,
                &roots,
                &stable_id,
                &extension_name,
                browser.as_deref(),
                profile.as_deref(),
                default_profile,
            )?;
            let plans = extensions
                .iter()
                .map(|extension| browser_extension_plan_value(extension, &roots))
                .collect::<Vec<_>>();
            let mut output = serde_json::json!({
                "read_only": true,
                "mutation_enabled": false,
                "extension_count": extensions.len(),
                "extensions": plans,
                "uncertainty": [
                    "browser sync or extension-store policy may reinstall managed items",
                    "browser-native uninstall completion is not yet brokered",
                    "residue cleanup requires separate review"
                ]
            });
            if extensions.len() == 1 {
                let first = output["extensions"][0].clone();
                if let (Some(output_object), Some(plan_object)) =
                    (output.as_object_mut(), first.as_object())
                {
                    for (key, value) in plan_object {
                        output_object.insert(key.clone(), value.clone());
                    }
                }
            }
            println!("{}", serde_json::to_string_pretty(&output)?);
        }
        Command::Browser {
            command: BrowserCommand::Profiles,
        } => {
            let roots = wcleaner_windows::browser_profile_roots_for_current_user();
            let inventory = wcleaner_browser::inventory_browser_profiles(&roots);
            let profiles = roots
                .iter()
                .map(|root| {
                    let extension_count = inventory
                        .extensions
                        .iter()
                        .filter(|extension| {
                            extension.browser == root.browser
                                && extension.profile_id == root.profile_id
                        })
                        .count();
                    serde_json::json!({
                        "browser": root.browser,
                        "profile_id": root.profile_id,
                        "profile_name": root.profile_name,
                        "root": root.root,
                        "cache_root": root.cache_root,
                        "exists": root.root.exists(),
                        "extension_count": extension_count,
                        "running_processes": wcleaner_windows::browser_processes_running(&root.browser),
                    })
                })
                .collect::<Vec<_>>();
            println!(
                "{}",
                serde_json::to_string_pretty(&serde_json::json!({
                    "profiles": profiles,
                    "inventory_issues": inventory.issues,
                    "read_only": true,
                }))?
            );
        }
        Command::Browser {
            command: BrowserCommand::Extensions,
        } => {
            let roots = wcleaner_windows::browser_profile_roots_for_current_user();
            let report = wcleaner_windows::browser_inventory_for_roots(&roots);
            print_operation_output(&report)?;
        }
        Command::Backup {
            command: BackupCommand::ListFiles { vault },
        } => {
            let vault = resolve_backup_vault(vault)?;
            let catalog = wcleaner_backup::list_file_backups_unverified(&vault)?;
            let (copies, corrupt_copies) =
                wcleaner_backup::list_file_copy_backups_unverified(&vault)?;
            println!(
                "{}",
                serde_json::to_string_pretty(&serde_json::json!({
                    "backups": catalog.backups,
                    "corrupt_backup_ids": catalog.corrupt_backup_ids,
                    "file_copies": copies,
                    "corrupt_file_copy_ids": corrupt_copies,
                }))?
            );
        }
        Command::Backup {
            command: BackupCommand::ListRegistry { vault },
        } => {
            let vault = resolve_backup_vault(vault)?;
            println!(
                "{}",
                serde_json::to_string_pretty(
                    &wcleaner_backup::registry::list_registry_backups_unverified(&vault)?
                )?
            );
        }
        Command::Backup {
            command: BackupCommand::ListHives { vault },
        } => {
            let vault = resolve_backup_vault(vault)?;
            println!(
                "{}",
                serde_json::to_string_pretty(
                    &wcleaner_backup::registry::list_registry_hive_backups_unverified(&vault)?
                )?
            );
        }
        Command::Backup {
            command:
                BackupCommand::CreateHives {
                    vault,
                    operation_id,
                    hive,
                },
        } => {
            struct CliDiskSpaceProbe;
            impl wcleaner_backup::DiskSpaceProbe for CliDiskSpaceProbe {
                fn ensure_free_space(
                    &self,
                    vault: &std::path::Path,
                    required_bytes: u64,
                ) -> Result<(), String> {
                    wcleaner_windows::ensure_free_space(vault, required_bytes)
                        .map_err(|error| error.to_string())?;
                    Ok(())
                }
            }
            let targets = wcleaner_backup::registry::resolve_registry_hive_targets(&hive)?;
            let vault = resolve_backup_vault(vault)?;
            wcleaner_windows::ensure_protected_backup_vault(&vault)
                .map_err(|error| anyhow::anyhow!("backup vault protection failed: {error}"))?;
            let now = std::time::SystemTime::now()
                .duration_since(std::time::UNIX_EPOCH)?
                .as_secs();
            let io = wcleaner_windows::WindowsRegistryHiveIo;
            let manifest = wcleaner_backup::registry::backup_registry_hives(
                &io,
                &targets,
                wcleaner_backup::registry::RegistryHiveBackupKind::Full,
                wcleaner_backup::registry::RegistryBackupContext {
                    vault: &vault,
                    operation_id: &operation_id,
                    now_epoch_seconds: now,
                    disk_space_probe: &CliDiskSpaceProbe,
                },
            )?;
            println!("{}", serde_json::to_string_pretty(&manifest)?);
        }
        Command::Backup {
            command: BackupCommand::StorageInfo { vault },
        } => {
            let vault_source = if vault.is_some() {
                "cli_argument"
            } else if std::env::var_os("WCLEANER_BACKUP_VAULT").is_some() {
                "environment_override"
            } else {
                "fixed_programdata_default"
            };
            let vault = resolve_backup_vault(vault)?;
            let files = wcleaner_backup::list_file_backups_unverified(&vault)?;
            let (file_copies, corrupt_file_copies) =
                wcleaner_backup::list_file_copy_backups_unverified(&vault)?;
            let registry = wcleaner_backup::registry::list_registry_backups_unverified(&vault)?;
            let hives = wcleaner_backup::registry::list_registry_hive_backups_unverified(&vault)?;
            let mut vault_bytes = 0u64;
            if vault.is_dir() {
                for entry in walkdir::WalkDir::new(&vault).follow_links(false) {
                    let entry = entry?;
                    if entry.file_type().is_file() {
                        vault_bytes = vault_bytes.saturating_add(entry.metadata()?.len());
                    }
                }
            }
            println!(
                "{}",
                serde_json::to_string_pretty(&serde_json::json!({
                    "vault": vault,
                    "exists": vault.exists(),
                    "read_only": true,
                    "file_backup_count": files.backups.len(),
                    "corrupt_file_backup_count": files.corrupt_backup_ids.len(),
                    "file_copy_backup_count": file_copies.len(),
                    "corrupt_file_copy_backup_count": corrupt_file_copies.len(),
                    "registry_backup_count": registry.backups.len(),
                    "corrupt_registry_backup_count": registry.corrupt_backup_ids.len(),
                    "registry_hive_backup_count": hives.backups.len(),
                    "corrupt_registry_hive_backup_count": hives.corrupt_backup_ids.len(),
                    "vault_file_bytes": vault_bytes,
                    "configuration_environment_variable": "WCLEANER_BACKUP_VAULT",
                    "vault_source": vault_source,
                    "storage_settings": {
                        "file_backups": "verified_vault_backup_is_the_default_for_recoverable_cleanup",
                        "recycle_bin_fallback": "best_effort_only_when_vault_cannot_preserve_metadata",
                        "automatic_retention_enabled": false,
                        "automatic_retention_days": null,
                        "manual_retention_command": "backup purge-older-than --days <days> --confirm",
                        "active_recovery_sets_survive_expiry": true,
                        "editable_storage_settings_ui": false,
                    },
                }))?
            );
        }
        Command::Backup {
            command:
                BackupCommand::OperationDetails {
                    vault,
                    database,
                    operation_id,
                    include_targets,
                },
        } => {
            let store = wcleaner_storage::ReadOnlyStore::open_existing(&database)
                .map_err(|error| target_invalid(error.to_string()))?;
            let record = store
                .operation_history_record(&operation_id)?
                .ok_or_else(|| {
                    target_invalid(format!("operation id not found in history: {operation_id}"))
                })?;
            let mut output = export_history(&[record], include_targets);
            let vault = resolve_backup_vault(vault)?;
            let registry_io = wcleaner_windows::WindowsRegistryBackupIo::default();
            let details = wcleaner_backup::manager::inspect_operation_backup_details(
                &store,
                &vault,
                &operation_id,
                None,
                &registry_io,
            )
            .map_err(backup_manager_cli_error)?;
            apply_backup_links(
                &mut output,
                &details.file_backups,
                &details.registry_backups,
            );
            println!(
                "{}",
                serde_json::to_string_pretty(&serde_json::json!({
                    "operation": output[0],
                    "file_backups": details.file_backups,
                    "registry_backups": details.registry_backups,
                    "registry_hive_backups": details.registry_hive_backups,
                    "rollback": details.rollback,
                    "vendor_changes_reversible": false,
                    "read_only": true,
                }))?
            );
        }
        Command::Backup {
            command: BackupCommand::RecoveryHelp { database },
        } => {
            let database_exists = database.is_file();
            let (unfinished, active_backup_ids) = if database_exists {
                let store = wcleaner_storage::ReadOnlyStore::open_existing(&database)
                    .map_err(|error| target_invalid(error.to_string()))?;
                (
                    store.unfinished_operations()?,
                    active_recovery_backup_ids(&database)?
                        .into_iter()
                        .collect::<Vec<_>>(),
                )
            } else {
                (Vec::new(), Vec::new())
            };
            let mut active_backup_ids = active_backup_ids;
            active_backup_ids.sort();
            println!(
                "{}",
                serde_json::to_string_pretty(&serde_json::json!({
                    "database": database,
                    "database_exists": database_exists,
                    "unfinished_operations": unfinished.iter().map(|(operation_id, state)| serde_json::json!({
                        "operation_id": operation_id,
                        "state": state,
                    })).collect::<Vec<_>>(),
                    "active_recovery_backup_ids": active_backup_ids,
                    "recovery_guidance": [
                        "Use `recover plan --operation-id <id>` for read-only recovery review.",
                        "Use `backup rollback-plan --operation-id <id>` for read-only leftover rollback review after cleanup finishes or before deciding against resume.",
                        "Use `recover resume --operation-id <id> --approve` only after reviewing the plan and machine state.",
                        "Use `backup verify-hives --backup-id <id>` before offline WinRE hive recovery; see docs/registry-backup.md.",
                        "Backups referenced by unfinished operations or unresolved rollback recovery are protected from manual and age-based purge.",
                        "Restoring leftover backups does not reinstall or undo a vendor uninstaller."
                    ],
                    "read_only": true,
                }))?
            );
        }
        Command::Backup {
            command:
                BackupCommand::RollbackPlan {
                    vault,
                    database,
                    operation_id,
                    backup_id,
                    item_key,
                },
        } => {
            let store = wcleaner_storage::ReadOnlyStore::open_existing(&database)
                .map_err(|error| target_invalid(error.to_string()))?;
            let vault = resolve_backup_vault(vault)?;
            let resolved_selection = resolve_operation_rollback_selection(
                &database,
                &vault,
                &operation_id,
                &backup_id,
                &item_key,
            )?;
            let selection = resolved_selection.as_deref();
            let registry_io = wcleaner_windows::WindowsRegistryBackupIo::default();
            let preview = wcleaner_backup::manager::inspect_operation_rollback(
                &store,
                &vault,
                &operation_id,
                selection,
                &registry_io,
            )
            .map_err(backup_manager_cli_error)?;
            println!("{}", serde_json::to_string_pretty(&preview)?);
        }
        Command::Backup {
            command:
                BackupCommand::Rollback {
                    vault,
                    database,
                    operation_id,
                    backup_id,
                    item_key,
                    confirm,
                },
        } => {
            if !confirm {
                return Err(approval_required(
                    "operation rollback requires --confirm after reviewing `backup rollback-plan`",
                ));
            }
            if !database.is_file() {
                return Err(target_invalid(format!(
                    "operation history database is missing: {}",
                    database.display()
                )));
            }
            let vault = resolve_backup_vault(vault)?;
            let resolved_selection = resolve_operation_rollback_selection(
                &database,
                &vault,
                &operation_id,
                &backup_id,
                &item_key,
            )?;
            let selection = resolved_selection.as_deref();
            let mut store = wcleaner_storage::Store::open(&database)?;
            let mut registry_io = wcleaner_windows::WindowsRegistryBackupIo::default();
            let report = wcleaner_backup::manager::execute_operation_rollback(
                &mut store,
                &vault,
                &operation_id,
                selection,
                Some(&wcleaner_windows::WindowsSecurityMetadataIo),
                &mut registry_io,
                std::time::SystemTime::now()
                    .duration_since(std::time::UNIX_EPOCH)?
                    .as_secs(),
            )
            .map_err(backup_manager_cli_error)?;
            let error_count = report.errors.len();
            println!("{}", serde_json::to_string_pretty(&report)?);
            if error_count > 0 {
                return Err(cli_exit_error(
                    EXIT_OPERATIONAL_FAILURE,
                    format!(
                        "operation rollback stopped after {error_count} backup error(s); remaining backups were not overwritten"
                    ),
                ));
            }
        }
        Command::Backup {
            command: BackupCommand::VerifyFile { vault, backup_id },
        } => {
            let vault = resolve_backup_vault(vault)?;
            let manifest = wcleaner_backup::verify_backup(&vault, &backup_id)?;
            println!("{}", serde_json::to_string_pretty(&manifest)?);
        }
        Command::Backup {
            command: BackupCommand::VerifyRegistry { vault, backup_id },
        } => {
            let vault = resolve_backup_vault(vault)?;
            let manifest = wcleaner_backup::registry::verify_registry_backup(&vault, &backup_id)?;
            println!("{}", serde_json::to_string_pretty(&manifest)?);
        }
        Command::Backup {
            command: BackupCommand::VerifyHives { vault, backup_id },
        } => {
            let vault = resolve_backup_vault(vault)?;
            let manifest =
                wcleaner_backup::registry::verify_registry_hive_backup(&vault, &backup_id)?;
            println!("{}", serde_json::to_string_pretty(&manifest)?);
        }
        Command::Backup {
            command:
                BackupCommand::RehearseHives {
                    vault,
                    backup_id,
                    rehearsal_root,
                },
        } => {
            let vault = resolve_backup_vault(vault)?;
            let mut io = wcleaner_windows::WindowsRegistryHiveIo;
            let report = wcleaner_backup::registry::rehearse_registry_hive_recovery(
                &mut io,
                &vault,
                &backup_id,
                &rehearsal_root,
            )?;
            println!("{}", serde_json::to_string_pretty(&report)?);
        }
        Command::Backup {
            command:
                BackupCommand::RestoreFile {
                    vault,
                    backup_id,
                    select,
                    preview,
                },
        } => {
            let vault = resolve_backup_vault(vault)?;
            let selection = (!select.is_empty()).then_some(select.as_slice());
            if preview {
                let preview = wcleaner_backup::preview_restore_backup(
                    &vault,
                    &backup_id,
                    None,
                    selection,
                    selection.is_some(),
                )?;
                println!("{}", serde_json::to_string_pretty(&preview)?);
                return Ok(());
            }
            let manifest = wcleaner_backup::restore_backup_selective_with_security(
                &vault,
                &backup_id,
                None,
                Some(&wcleaner_windows::WindowsSecurityMetadataIo),
                selection,
                selection.is_some(),
            )?;
            println!("{}", serde_json::to_string_pretty(&manifest)?);
        }
        Command::Backup {
            command:
                BackupCommand::RestoreCopy {
                    vault,
                    backup_id,
                    replace,
                    confirm,
                },
        } => {
            let vault = resolve_backup_vault(vault)?;
            if replace {
                if !confirm {
                    return Err(approval_required(
                        "replacing an existing copy-only restore destination requires --confirm after reviewing the conflict and ensuring applications using it are stopped",
                    ));
                }
                let elapsed = std::time::SystemTime::now().duration_since(std::time::UNIX_EPOCH)?;
                let now = elapsed.as_secs();
                let safety_operation_id = format!(
                    "restore-copy-safety-{backup_id}-{now}-{}",
                    elapsed.subsec_nanos()
                );
                let outcome = wcleaner_backup::restore_file_copy_backup_replacing(
                    &vault,
                    &backup_id,
                    &safety_operation_id,
                    now,
                )?;
                println!(
                    "{}",
                    serde_json::to_string_pretty(&serde_json::json!({
                        "restored_path": outcome.destination,
                        "safety_backup_id": outcome.safety_backup_id,
                        "replaced_existing": outcome.safety_backup_id.is_some(),
                        "backup_id": backup_id,
                    }))?
                );
            } else {
                let restored = wcleaner_backup::restore_file_copy_backup(&vault, &backup_id)?;
                println!(
                    "{}",
                    serde_json::to_string_pretty(&serde_json::json!({
                        "restored_path": restored,
                        "backup_id": backup_id,
                        "replaced_existing": false,
                    }))?
                );
            }
        }
        Command::Backup {
            command:
                BackupCommand::RestoreRegistry {
                    vault,
                    backup_id,
                    select_value,
                },
        } => {
            let vault = resolve_backup_vault(vault)?;
            let mut io = wcleaner_windows::WindowsRegistryBackupIo::default();
            let snapshot = if select_value.is_empty() {
                wcleaner_backup::registry::restore_registry_backup(&mut io, &vault, &backup_id)?
            } else {
                wcleaner_backup::registry::restore_registry_backup_selected_values(
                    &mut io,
                    &vault,
                    &backup_id,
                    &select_value,
                )?
            };
            println!("{}", serde_json::to_string_pretty(&snapshot)?);
        }
        Command::Backup {
            command:
                BackupCommand::PurgeOlderThan {
                    vault,
                    days,
                    confirm,
                    database,
                },
        } => {
            if !confirm {
                return Err(approval_required(
                    "purging backups by age requires --confirm",
                ));
            }
            let vault = resolve_backup_vault(vault)?;
            let now = std::time::SystemTime::now()
                .duration_since(std::time::UNIX_EPOCH)?
                .as_secs();
            let _cleanup_guard = lock_recovery_purge_coordination(&database)?;
            let active_backup_ids = active_recovery_backup_ids(&database)?;
            let report = wcleaner_backup::manager::purge_backups_older_than(
                &vault,
                days,
                now,
                &active_backup_ids,
            )?;
            println!("{}", serde_json::to_string_pretty(&report)?);
        }
        Command::Backup {
            command:
                BackupCommand::PurgeFile {
                    vault,
                    backup_id,
                    confirm,
                    database,
                },
        } => {
            if !confirm {
                return Err(approval_required("purging a backup requires --confirm"));
            }
            let _cleanup_guard = lock_recovery_purge_coordination(&database)?;
            if active_recovery_backup_ids(&database)?.contains(&backup_id) {
                return Err(blocked_by_state(
                    "backup is referenced by unfinished cleanup or unresolved rollback recovery; purge refused",
                ));
            }
            let vault = resolve_backup_vault(vault)?;
            let purged = wcleaner_backup::purge_file_backup(&vault, &backup_id)?;
            println!("{}", serde_json::to_string_pretty(&purged)?);
        }
        Command::Backup {
            command:
                BackupCommand::PurgeCopy {
                    vault,
                    backup_id,
                    confirm,
                    database,
                },
        } => {
            if !confirm {
                return Err(approval_required(
                    "purging a copy-only backup requires --confirm",
                ));
            }
            let _cleanup_guard = lock_recovery_purge_coordination(&database)?;
            if active_recovery_backup_ids(&database)?.contains(&backup_id) {
                return Err(blocked_by_state(
                    "backup is referenced by unfinished cleanup or unresolved rollback recovery; purge refused",
                ));
            }
            let vault = resolve_backup_vault(vault)?;
            let purged = wcleaner_backup::purge_file_copy_backup(&vault, &backup_id)?;
            println!("{}", serde_json::to_string_pretty(&purged)?);
        }
        Command::Backup {
            command:
                BackupCommand::PurgeRegistry {
                    vault,
                    backup_id,
                    confirm,
                    database,
                },
        } => {
            if !confirm {
                return Err(approval_required("purging a backup requires --confirm"));
            }
            let _cleanup_guard = lock_recovery_purge_coordination(&database)?;
            if active_recovery_backup_ids(&database)?.contains(&backup_id) {
                return Err(blocked_by_state(
                    "backup is referenced by unfinished cleanup or unresolved rollback recovery; purge refused",
                ));
            }
            let vault = resolve_backup_vault(vault)?;
            let purged = wcleaner_backup::registry::purge_registry_backup(&vault, &backup_id)?;
            println!("{}", serde_json::to_string_pretty(&purged)?);
        }
        Command::Backup {
            command:
                BackupCommand::PurgeHives {
                    vault,
                    backup_id,
                    confirm,
                    database,
                },
        } => {
            if !confirm {
                return Err(approval_required("purging a backup requires --confirm"));
            }
            let _cleanup_guard = lock_recovery_purge_coordination(&database)?;
            if active_recovery_backup_ids(&database)?.contains(&backup_id) {
                return Err(blocked_by_state(
                    "backup is referenced by unfinished cleanup or unresolved rollback recovery; purge refused",
                ));
            }
            let vault = resolve_backup_vault(vault)?;
            let purged = wcleaner_backup::registry::purge_registry_hive_backup(&vault, &backup_id)?;
            println!("{}", serde_json::to_string_pretty(&purged)?);
        }
        Command::ShellIntegration { command } => {
            let exe = std::env::current_exe()
                .map_err(|error| anyhow::anyhow!("current executable path unavailable: {error}"))?;
            match command {
                ShellIntegrationCommand::Status => {
                    let states =
                        wcleaner_windows::shell_integration_status(&exe).map_err(target_invalid)?;
                    println!(
                        "{}",
                        serde_json::to_string_pretty(&serde_json::json!({
                            "read_only": true,
                            "executable": exe.display().to_string(),
                            "verbs": states,
                            "note": "verbs are current-user HKCU registrations only; no elevation is required or used",
                        }))?
                    );
                }
                ShellIntegrationCommand::Register { approve } => {
                    if !approve {
                        return Err(approval_required(
                            "shell integration registration requires --approve after reviewing that HKCU context-menu verbs will be written for the current user",
                        ));
                    }
                    let states = wcleaner_windows::register_shell_integration(&exe)
                        .map_err(target_invalid)?;
                    println!(
                        "{}",
                        serde_json::to_string_pretty(&serde_json::json!({
                            "registered": true,
                            "verified": true,
                            "executable": exe.display().to_string(),
                            "verbs": states,
                            "elevation": "not required: current-user HKCU only; elevation would write the wrong user context",
                            "reversal": "wcleaner-cli shell-integration unregister --approve removes exactly these verb keys",
                        }))?
                    );
                }
                ShellIntegrationCommand::Unregister { approve } => {
                    if !approve {
                        return Err(approval_required(
                            "shell integration removal requires --approve after reviewing that WCleaner HKCU verb keys will be deleted",
                        ));
                    }
                    let states =
                        wcleaner_windows::remove_shell_integration(&exe).map_err(target_invalid)?;
                    println!(
                        "{}",
                        serde_json::to_string_pretty(&serde_json::json!({
                            "registered": false,
                            "verified_absent": states.iter().all(|state| !state.present),
                            "verbs": states,
                        }))?
                    );
                }
            }
        }
        Command::WindowsApps {
            command:
                WindowsAppsCommand::List {
                    match_patterns,
                    inventory_fixture,
                },
        } => {
            let compiled_patterns = CompiledWildcardPatterns::new(&match_patterns);
            let entries = load_store_app_entries_for_cli(inventory_fixture.as_ref())?
                .into_iter()
                .filter(|entry| store_app_matches(entry, &compiled_patterns))
                .collect::<Vec<_>>();
            println!("{}", serde_json::to_string_pretty(&entries)?);
        }
        Command::WindowsApps {
            command:
                WindowsAppsCommand::Export {
                    match_patterns,
                    format,
                    output,
                    offset,
                    limit,
                    inventory_fixture,
                },
        } => {
            let compiled_patterns = CompiledWildcardPatterns::new(&match_patterns);
            let entries = load_store_app_entries_for_cli(inventory_fixture.as_ref())?
                .into_iter()
                .filter(|entry| store_app_matches(entry, &compiled_patterns))
                .skip(offset)
                .take(limit.unwrap_or(usize::MAX))
                .collect::<Vec<_>>();
            let contents = match format {
                InventoryOutputFormat::Json => serde_json::to_string_pretty(&entries)?,
                InventoryOutputFormat::Txt
                | InventoryOutputFormat::Html
                | InventoryOutputFormat::Xls
                | InventoryOutputFormat::Csv => {
                    let rows = entries.iter().map(store_app_export_row).collect::<Vec<_>>();
                    let export_format = match format {
                        InventoryOutputFormat::Txt => {
                            wcleaner_exporters::InventoryExportFormat::Txt
                        }
                        InventoryOutputFormat::Html => {
                            wcleaner_exporters::InventoryExportFormat::Html
                        }
                        InventoryOutputFormat::Xls => {
                            wcleaner_exporters::InventoryExportFormat::Xls
                        }
                        InventoryOutputFormat::Csv => {
                            wcleaner_exporters::InventoryExportFormat::Csv
                        }
                        InventoryOutputFormat::Json => unreachable!(),
                    };
                    wcleaner_exporters::export_table(
                        &STORE_APP_EXPORT_HEADERS,
                        &rows,
                        export_format,
                    )
                }
            };
            std::fs::write(&output, contents)
                .with_context(|| format!("failed to write {}", output.display()))?;
        }
        Command::WindowsApps {
            command:
                WindowsAppsCommand::Inventory {
                    user_sids,
                    all_users,
                    include_provisioned,
                    inventory_fixture,
                },
        } => {
            for sid in &user_sids {
                if !wcleaner_windows::is_valid_store_app_user_sid(sid) {
                    return Err(target_invalid(format!(
                        "invalid user security id for package inventory: {sid}"
                    )));
                }
            }
            let query = wcleaner_windows::StoreAppInventoryQuery {
                user_sids,
                all_users,
                include_provisioned,
            };
            let inventory = load_store_app_inventory_for_cli(inventory_fixture.as_ref(), &query)?;
            println!("{}", serde_json::to_string_pretty(&inventory)?);
        }
        Command::WindowsApps {
            command:
                WindowsAppsCommand::CompareAccounts {
                    left_user_sid,
                    right_user_sid,
                    inventory_fixture,
                },
        } => {
            for sid in [&left_user_sid, &right_user_sid] {
                if !wcleaner_windows::is_valid_store_app_user_sid(sid) {
                    return Err(target_invalid(format!(
                        "invalid user security id for account comparison: {sid}"
                    )));
                }
            }
            let query = wcleaner_windows::StoreAppInventoryQuery {
                user_sids: vec![left_user_sid.clone(), right_user_sid.clone()],
                all_users: false,
                include_provisioned: false,
            };
            let inventory = load_store_app_inventory_for_cli(inventory_fixture.as_ref(), &query)?;
            let comparison = wcleaner_windows::compare_store_app_account_registrations(
                &inventory,
                &left_user_sid,
                &right_user_sid,
            )
            .map_err(blocked_by_state)?;
            println!("{}", serde_json::to_string_pretty(&comparison)?);
        }
        Command::WindowsApps {
            command:
                WindowsAppsCommand::PlanReset {
                    package_full_name,
                    inventory_fixture,
                },
        } => {
            let query = wcleaner_windows::StoreAppInventoryQuery {
                user_sids: Vec::new(),
                all_users: false,
                include_provisioned: true,
            };
            let inventory = load_store_app_inventory_for_cli(inventory_fixture.as_ref(), &query)?;
            let entries = wcleaner_windows::current_user_store_app_entries(&inventory)
                .map_err(blocked_by_state)?;
            let selected = resolve_resettable_store_apps(&entries, &package_full_name)?;
            let simulator = inventory_fixture
                .as_ref()
                .map(|path| {
                    wcleaner_windows::StoreAppOperationSimulator::load_optional(path)
                        .map_err(target_invalid)
                })
                .transpose()?
                .flatten();
            let reset_available = simulator
                .as_ref()
                .map(wcleaner_windows::StoreAppOperationSimulator::reset_is_available)
                .unwrap_or_else(wcleaner_windows::reset_appx_package_available);
            println!(
                "{}",
                serde_json::to_string_pretty(&serde_json::json!({
                    "scan_only": true,
                    "mutation_enabled": false,
                    "reset_available": reset_available,
                    "account_scope": "current_user",
                    "confirmation": {
                        "approve_required": true,
                        "confirm_data_loss_required": true,
                        "all_user_reset_supported": false,
                    },
                    "batch_size": selected.len(),
                    "packages": selected.iter().map(|entry| serde_json::json!({
                        "name": entry.name,
                        "package_full_name": entry.package_full_name,
                        "publisher": entry.publisher,
                        "version": entry.version,
                        "identity_sha256": wcleaner_windows::store_app_identity_sha256(entry),
                        "data_loss_warning": "reset deletes the app's local data for the current user but keeps the package installed",
                        "current_user_registration": true,
                        "registration": store_app_registration_evidence(&inventory, entry),
                        "provisioning_unchanged": true,
                        "provisioning": store_app_provisioning_evidence(&inventory, entry),
                    })).collect::<Vec<_>>(),
                }))?
            );
            if !reset_available {
                return Err(blocked_by_state(
                    "Reset-AppxPackage is unavailable on this Windows installation",
                ));
            }
        }
        Command::WindowsApps {
            command:
                WindowsAppsCommand::PlanRemove {
                    package_full_name,
                    package_name,
                    all_users,
                    inventory_fixture,
                },
        } => {
            let query = wcleaner_windows::StoreAppInventoryQuery {
                user_sids: Vec::new(),
                all_users,
                include_provisioned: true,
            };
            let inventory = load_store_app_inventory_for_cli(inventory_fixture.as_ref(), &query)?;
            if all_users
                && !wcleaner_windows::store_app_all_user_removal_supported(&inventory.support)
            {
                return Err(blocked_by_state(format!(
                    "all-user package removal requires Windows 10 version 1809 (build 17763) or later; {}",
                    inventory.support.detail
                )));
            }
            let entries = scoped_store_app_entries_for_removal(&inventory, all_users)?;
            let package_full_name =
                resolve_store_app_package_full_names(&entries, &package_full_name, &package_name)?;
            let selected = resolve_removable_store_apps(&entries, &package_full_name)?;
            println!(
                "{}",
                serde_json::to_string_pretty(&serde_json::json!({
                    "scan_only": true,
                    "mutation_enabled": false,
                    "batch_size": selected.len(),
                    "account_scope": if all_users { "all_users" } else { "current_user" },
                    "all_user_removal_supported": all_users.then(|| {
                        wcleaner_windows::store_app_all_user_removal_supported(&inventory.support)
                    }),
                    "confirmation": {
                        "approve_required": true,
                        "confirm_all_users_required": all_users,
                        "deprovision_confirmation_offered": false,
                    },
                    "packages": selected.iter().map(|AppRemovalSelection {entry, skip_reason}| serde_json::json!({
                        "name": entry.name,
                        "package_full_name": entry.package_full_name,
                        "publisher": entry.publisher,
                        "version": entry.version,
                        "install_location": entry.install_location,
                        "identity_sha256": wcleaner_windows::store_app_identity_sha256(entry),
                        "skip_reason": skip_reason,
                        "dependencies": entry.dependencies,
                        "current_user_registration": store_app_registration_evidence(&inventory, entry)["current_user_registration"],
                        "registration": store_app_registration_evidence(&inventory, entry),
                        "provisioning_unchanged": true,
                        "provisioning": store_app_provisioning_evidence(&inventory, entry),
                    })).collect::<Vec<_>>(),
                }))?
            );
        }
        Command::WindowsApps {
            command:
                WindowsAppsCommand::Reset {
                    package_full_name,
                    approve,
                    confirm_data_loss,
                    inventory_fixture,
                    database,
                },
        } => {
            if !approve {
                return Err(approval_required(
                    "Windows app reset requires --approve after reviewing the exact package identities",
                ));
            }
            if !confirm_data_loss {
                return Err(approval_required(
                    "Windows app reset deletes current-user app data and requires --confirm-data-loss",
                ));
            }
            let query = wcleaner_windows::StoreAppInventoryQuery {
                user_sids: Vec::new(),
                all_users: false,
                include_provisioned: true,
            };
            let (inventory, simulator) = load_store_app_inventory_and_operation_simulator(
                inventory_fixture.as_ref(),
                &query,
            )?;
            let reset_available = simulator
                .as_ref()
                .map(wcleaner_windows::StoreAppOperationSimulator::reset_is_available)
                .unwrap_or_else(wcleaner_windows::reset_appx_package_available);
            if !reset_available {
                return Err(blocked_by_state(
                    "Reset-AppxPackage is unavailable on this Windows installation",
                ));
            }
            let entries = wcleaner_windows::current_user_store_app_entries(&inventory)
                .map_err(blocked_by_state)?;
            let selected = resolve_resettable_store_apps(&entries, &package_full_name)?;
            let user_sid = wcleaner_windows::current_user_sid()
                .ok_or_else(|| anyhow::anyhow!("current user SID unavailable"))?;
            let now = std::time::SystemTime::now()
                .duration_since(std::time::UNIX_EPOCH)?
                .as_secs();
            let plan = wcleaner_core::OperationPlan {
                id: format!(
                    "cli-windows-app-reset-{}",
                    wcleaner_core::stable_hex_digest(
                        format!(
                            "{}|{now}|{user_sid}|current_user",
                            package_full_name.join(";")
                        )
                        .as_bytes()
                    )
                ),
                module: wcleaner_core::Module::WindowsApps,
                account_scope: wcleaner_core::AccountScope::CurrentUser,
                scan_intensity: Some(wcleaner_core::ScanIntensity::Safe),
                targets: selected
                    .iter()
                    .map(|entry| wcleaner_core::CleanupTarget::StoreAppPackageReset {
                        package_full_name: entry.package_full_name.clone(),
                        expected_identity_sha256: wcleaner_windows::store_app_identity_sha256(
                            entry,
                        ),
                    })
                    .collect(),
                requested_by_sid: user_sid.clone(),
                created_epoch_seconds: now,
            };
            let approval = wcleaner_core::Approval {
                operation_id: plan.id.clone(),
                plan_fingerprint: plan.fingerprint(),
                account_scope: plan.account_scope.clone(),
                granted_by_sid: user_sid,
                expires_epoch_seconds: wcleaner_core::approval_expiration_epoch_seconds(
                    now,
                    plan.targets.len(),
                ),
            };
            let fixture_backed_simulation = simulator.is_some();
            let mut executor = connect_store_app_operation_executor(
                simulator,
                &plan,
                &approval,
                now,
                wcleaner_windows::StoreAppRemovalScope::CurrentUser,
            )?;
            let (report, items) =
                execute_store_app_plan(&plan, &approval, &database, &mut executor, now)?;
            print_operation_output(&serde_json::json!({
                "reset": report,
                "account_scope": "current_user",
                "fixture_backed_simulation": fixture_backed_simulation,
                "items": items,
            }))?;
        }
        Command::WindowsApps {
            command:
                WindowsAppsCommand::Remove {
                    package_full_name,
                    package_name,
                    approve,
                    all_users,
                    confirm_all_users,
                    scan_leftovers,
                    inventory_fixture,
                    database,
                },
        } => {
            if confirm_all_users && !all_users {
                return Err(target_invalid(
                    "--confirm-all-users is valid only together with --all-users",
                ));
            }
            if !approve {
                return Err(approval_required(
                    "Windows app removal requires --approve after reviewing the exact package identities",
                ));
            }
            if all_users && !confirm_all_users {
                return Err(approval_required(
                    "all-user Windows app removal affects package registrations for other users and requires --confirm-all-users; it never deprovisions packages",
                ));
            }
            let query = wcleaner_windows::StoreAppInventoryQuery {
                user_sids: Vec::new(),
                all_users,
                include_provisioned: true,
            };
            let (inventory, simulator) = load_store_app_inventory_and_operation_simulator(
                inventory_fixture.as_ref(),
                &query,
            )?;
            if all_users
                && !wcleaner_windows::store_app_all_user_removal_supported(&inventory.support)
            {
                return Err(blocked_by_state(format!(
                    "all-user package removal requires Windows 10 version 1809 (build 17763) or later; {}",
                    inventory.support.detail
                )));
            }
            let entries = scoped_store_app_entries_for_removal(&inventory, all_users)?;
            let package_full_name =
                resolve_store_app_package_full_names(&entries, &package_full_name, &package_name)?;
            let selected = resolve_removable_store_apps(&entries, &package_full_name)?;
            let user_sid = wcleaner_windows::current_user_sid()
                .ok_or_else(|| anyhow::anyhow!("current user SID unavailable"))?;
            let now = std::time::SystemTime::now()
                .duration_since(std::time::UNIX_EPOCH)?
                .as_secs();
            let account_scope = if all_users {
                wcleaner_core::AccountScope::AllUsers
            } else {
                wcleaner_core::AccountScope::CurrentUser
            };
            let removal_scope = if all_users {
                wcleaner_windows::StoreAppRemovalScope::AllUsers
            } else {
                wcleaner_windows::StoreAppRemovalScope::CurrentUser
            };
            let plan = wcleaner_core::OperationPlan {
                id: format!(
                    "cli-windows-app-remove-{}",
                    wcleaner_core::stable_hex_digest(
                        format!(
                            "{}|{now}|{user_sid}|{}",
                            package_full_name.join(";"),
                            removal_scope.as_str()
                        )
                        .as_bytes()
                    )
                ),
                module: wcleaner_core::Module::WindowsApps,
                account_scope,
                scan_intensity: Some(wcleaner_core::ScanIntensity::Safe),
                targets: selected.iter().map(store_app_batch_target).collect(),
                requested_by_sid: user_sid.clone(),
                created_epoch_seconds: now,
            };
            let approval = wcleaner_core::Approval {
                operation_id: plan.id.clone(),
                plan_fingerprint: plan.fingerprint(),
                account_scope: plan.account_scope.clone(),
                granted_by_sid: user_sid,
                expires_epoch_seconds: wcleaner_core::approval_expiration_epoch_seconds(
                    now,
                    plan.targets.len(),
                ),
            };
            let fixture_backed_simulation = simulator.is_some();
            let mut executor = connect_store_app_operation_executor(
                simulator,
                &plan,
                &approval,
                now,
                removal_scope,
            )?;
            let (report, items) =
                execute_store_app_plan(&plan, &approval, &database, &mut executor, now)?;
            let leftover_scan = if scan_leftovers
                && report.completed_items == selected.len()
                && !report.cancelled
                && report.failed_items == 0
            {
                let scan_cancel = cli_cancellation_token()?;
                let roots = selected
                    .iter()
                    .filter_map(|selection| {
                        let entry = &selection.entry;
                        entry.install_location.as_ref().map(|path| {
                            wcleaner_scanner::FileScanRoot::owned_install_path(
                                path,
                                format!("removed store app package {}", entry.package_full_name),
                            )
                        })
                    })
                    .collect::<Vec<_>>();
                let scan = wcleaner_scanner::scan_file_roots(&wcleaner_scanner::FileScanOptions {
                    roots,
                    intensity: wcleaner_core::ScanIntensity::Safe,
                    custom_exclusions: Vec::new(),
                    max_depth: 8,
                    max_entries: 10_000,
                    cancel_after_entries: None,
                    cancel_requested: Some(scan_cancel),
                });
                serde_json::json!({
                    "requested": true,
                    "read_only": true,
                    "candidates": scan.candidates,
                    "issues": scan.issues,
                    "truncated": scan.truncated,
                    "cancelled": scan.cancelled,
                })
            } else {
                serde_json::json!({
                    "requested": scan_leftovers,
                    "skipped": scan_leftovers,
                    "reason": if scan_leftovers {
                        "scan runs only after every approved package removal completes"
                    } else {
                        "not requested"
                    }
                })
            };
            let leftover_scan_journal = match journal_store_app_leftover_scan(
                &database,
                &report.operation_id,
                &leftover_scan,
            ) {
                Ok(status) => status,
                Err(error) => serde_json::json!({
                    "attempted": true,
                    "journaled": false,
                    "error": error.to_string(),
                }),
            };
            print_operation_output(&serde_json::json!({
                "removal": report,
                "skipped_items": items.iter().filter(|item| item["state"] == "skipped").count(),
                "account_scope": removal_scope.as_str(),
                "fixture_backed_simulation": fixture_backed_simulation,
                "items": items,
                "leftover_scan": leftover_scan,
                "leftover_scan_journal": leftover_scan_journal,
            }))?;
        }
        Command::Autoruns {
            command: AutorunsCommand::List { match_patterns },
        } => {
            let compiled_patterns = CompiledWildcardPatterns::new(&match_patterns);
            let entries = wcleaner_windows::enumerate_startup_entries()
                .into_iter()
                .filter(|entry| {
                    compiled_patterns.is_empty()
                        || compiled_patterns.matches_any(&entry.name)
                        || compiled_patterns.matches_any(&entry.command)
                })
                .collect::<Vec<_>>();
            println!("{}", serde_json::to_string_pretty(&entries)?);
        }
        Command::Autoruns {
            command: AutorunsCommand::Services { match_patterns },
        } => {
            let compiled_patterns = CompiledWildcardPatterns::new(&match_patterns);
            let entries = wcleaner_windows::enumerate_services()
                .map_err(|error| anyhow::anyhow!(error))?
                .into_iter()
                .filter(|entry| {
                    compiled_patterns.is_empty()
                        || compiled_patterns.matches_any(&entry.name)
                        || compiled_patterns.matches_any(&entry.display_name)
                        || entry
                            .path_name
                            .as_deref()
                            .is_some_and(|path| compiled_patterns.matches_any(path))
                })
                .collect::<Vec<_>>();
            let entries = entries
                .into_iter()
                .map(|entry| {
                    let mut value = serde_json::to_value(&entry).expect("service serialization");
                    if let Some(reason) = wcleaner_windows::service_protection_reason(&entry.name) {
                        value["protected"] = serde_json::json!(true);
                        value["protection_reason"] = serde_json::json!(reason);
                    } else {
                        value["protected"] = serde_json::json!(false);
                    }
                    value
                })
                .collect::<Vec<_>>();
            println!("{}", serde_json::to_string_pretty(&entries)?);
        }
        Command::Autoruns {
            command: AutorunsCommand::Tasks { match_patterns },
        } => {
            let compiled_patterns = CompiledWildcardPatterns::new(&match_patterns);
            let entries = wcleaner_windows::enumerate_scheduled_tasks()
                .map_err(|error| anyhow::anyhow!(error))?
                .into_iter()
                .filter(|entry| {
                    compiled_patterns.is_empty()
                        || compiled_patterns.matches_any(&entry.task_name)
                        || compiled_patterns.matches_any(&entry.task_path)
                        || entry
                            .author
                            .as_deref()
                            .is_some_and(|author| compiled_patterns.matches_any(author))
                })
                .collect::<Vec<_>>();
            let entries = entries
                .into_iter()
                .map(|entry| {
                    let mut value = serde_json::to_value(&entry).expect("task serialization");
                    if let Some(reason) = wcleaner_windows::scheduled_task_protection_reason(
                        &entry.task_path,
                        &entry.task_name,
                    ) {
                        value["protected"] = serde_json::json!(true);
                        value["protection_reason"] = serde_json::json!(reason);
                    } else {
                        value["protected"] = serde_json::json!(false);
                    }
                    value
                })
                .collect::<Vec<_>>();
            println!("{}", serde_json::to_string_pretty(&entries)?);
        }
        Command::Autoruns {
            command:
                AutorunsCommand::SetEnabled {
                    id,
                    enable,
                    disable: _,
                    approve,
                    database,
                },
        } => {
            if !approve {
                return Err(approval_required(
                    "startup state changes require --approve after reviewing the exact startup entry",
                ));
            }
            let entry = wcleaner_windows::enumerate_startup_entries()
                .into_iter()
                .find(|entry| entry.id == id)
                .ok_or_else(|| {
                    target_invalid("startup entry id was not found or was not unique")
                })?;
            let registry_view = entry.registry_view.clone().ok_or_else(|| {
                anyhow::anyhow!(
                    "only registry Run/RunOnce startup entries support reversible state changes"
                )
            })?;
            let desired_enabled = enable;
            let target = wcleaner_core::CleanupTarget::StartupEntry {
                startup_id: entry.id.clone(),
                name: entry.name.clone(),
                command: entry.command.clone(),
                source: entry.source.clone(),
                registry_view,
                enabled: desired_enabled,
            };
            let account_scope = if entry.source.to_ascii_uppercase().starts_with("HKLM\\") {
                wcleaner_core::AccountScope::Machine
            } else {
                wcleaner_core::AccountScope::CurrentUser
            };
            let report = execute_privileged_file_targets(
                wcleaner_core::Module::Autoruns,
                vec![target],
                &database,
                "startup-state",
                account_scope,
            )?;
            print_operation_output(&serde_json::json!({
                "startup_id": entry.id,
                "desired_enabled": desired_enabled,
                "execution": report,
            }))?;
        }
        Command::Autoruns {
            command:
                AutorunsCommand::Add {
                    name,
                    command,
                    machine,
                    x86,
                    run_once,
                    approve,
                    database,
                },
        } => {
            if !approve {
                return Err(approval_required(
                    "startup addition requires --approve after reviewing the exact name, command, account scope, and registry view",
                ));
            }
            let root = if machine { "HKLM" } else { "HKCU" };
            let leaf = if run_once { "RunOnce" } else { "Run" };
            let source = format!(r"{root}\Software\Microsoft\Windows\CurrentVersion\{leaf}");
            let registry_view = if x86 {
                wcleaner_core::RegistryView::X86
            } else {
                wcleaner_core::RegistryView::X64
            };
            let target = wcleaner_core::CleanupTarget::StartupEntryAddition {
                name: name.clone(),
                command: command.clone(),
                source: source.clone(),
                registry_view: registry_view.clone(),
            };
            let startup_id = wcleaner_core::stable_hex_digest(
                format!("startup|{source}|{registry_view:?}|{name}").as_bytes(),
            );
            let account_scope = if machine {
                wcleaner_core::AccountScope::Machine
            } else {
                wcleaner_core::AccountScope::CurrentUser
            };
            let report = execute_privileged_file_targets(
                wcleaner_core::Module::Autoruns,
                vec![target],
                &database,
                "startup-add",
                account_scope,
            )?;
            print_operation_output(&serde_json::json!({
                "startup_id": startup_id,
                "added": true,
                "execution": report,
            }))?;
        }
        Command::Autoruns {
            command:
                AutorunsCommand::TaskSetEnabled {
                    path,
                    name,
                    enable,
                    disable: _,
                    approve,
                    database,
                },
        } => {
            if !approve {
                return Err(approval_required(
                    "scheduled task state changes require --approve after reviewing the exact task path, name, and desired state",
                ));
            }
            if let Some(reason) = wcleaner_windows::scheduled_task_protection_reason(&path, &name) {
                return Err(target_invalid(format!(
                    "scheduled task {path}{name} is protected as {reason}; state changes are refused"
                )));
            }
            let task_file = std::path::Path::new(r"C:\Windows\System32\Tasks")
                .join(path.trim_matches('\\'))
                .join(&name);
            if !task_file.is_file() {
                return Err(target_invalid(format!(
                    "scheduled task definition was not found at {}",
                    task_file.display()
                )));
            }
            let desired_enabled = enable;
            let report = execute_privileged_file_targets(
                wcleaner_core::Module::Autoruns,
                vec![wcleaner_core::CleanupTarget::ScheduledTaskState {
                    task_path: path.clone(),
                    task_name: name.clone(),
                    desired_enabled,
                }],
                &database,
                "scheduled-task-state",
                wcleaner_core::AccountScope::Machine,
            )?;
            print_operation_output(&serde_json::json!({
                "task_path": path,
                "task_name": name,
                "desired_enabled": desired_enabled,
                "execution": report,
            }))?;
        }
        Command::Autoruns {
            command:
                AutorunsCommand::TaskRemove {
                    path,
                    name,
                    approve,
                    database,
                },
        } => {
            if !approve {
                return Err(approval_required(
                    "scheduled task removal requires --approve after reviewing the exact task identity; the definition XML is journaled for recovery",
                ));
            }
            if !wcleaner_windows::valid_scheduled_task_identity(&path, &name) {
                return Err(target_invalid("scheduled task path/name is invalid"));
            }
            let task_file = std::path::Path::new(r"C:\Windows\System32\Tasks")
                .join(path.trim_matches('\\'))
                .join(&name);
            if !task_file.exists() {
                return Err(target_invalid(format!(
                    "scheduled task {path}{name} was not found"
                )));
            }
            let target = wcleaner_core::CleanupTarget::ScheduledTaskRemoval {
                task_path: path.clone(),
                task_name: name.clone(),
            };
            let report = execute_privileged_file_targets(
                wcleaner_core::Module::Autoruns,
                vec![target],
                &database,
                "scheduled-task-remove",
                wcleaner_core::AccountScope::Machine,
            )?;
            print_operation_output(&serde_json::json!({
                "task_path": path,
                "task_name": name,
                "execution": report,
            }))?;
        }
        Command::Autoruns {
            command:
                AutorunsCommand::ServiceRemove {
                    name,
                    approve,
                    database,
                },
        } => {
            if !approve {
                return Err(approval_required(
                    "service removal requires --approve after reviewing the exact service; its configuration is journaled for recovery",
                ));
            }
            if let Some(reason) = wcleaner_windows::service_protection_reason(&name) {
                return Err(target_invalid(format!(
                    "service {name} is protected as {reason}; removal is refused"
                )));
            }
            if wcleaner_windows::service_startup_entry(&name).is_none() {
                return Err(target_invalid(format!(
                    "service {name} was not found in the service inventory"
                )));
            }
            let target = wcleaner_core::CleanupTarget::ServiceRemoval {
                service_name: name.clone(),
            };
            let report = execute_privileged_file_targets(
                wcleaner_core::Module::Autoruns,
                vec![target],
                &database,
                "service-remove",
                wcleaner_core::AccountScope::Machine,
            )?;
            print_operation_output(&serde_json::json!({
                "service_name": name,
                "execution": report,
            }))?;
        }
        Command::Autoruns {
            command:
                AutorunsCommand::ServiceAdd {
                    name,
                    display_name,
                    binary_path,
                    start_type,
                    approve,
                    database,
                },
        } => {
            if !approve {
                return Err(approval_required(
                    "service additions require --approve after reviewing the exact service name, binary, and start type",
                ));
            }
            wcleaner_windows::validate_service_addition_input(
                &name,
                &display_name,
                &binary_path,
                start_type.as_u32(),
            )
            .map_err(target_invalid)?;
            if wcleaner_windows::service_startup_entry(&name).is_some() {
                return Err(target_invalid(format!(
                    "service {name} already exists in the service inventory"
                )));
            }
            let target = wcleaner_core::CleanupTarget::ServiceAddition {
                service_name: name.clone(),
                display_name: display_name.clone(),
                binary_path: binary_path.clone(),
                desired_start_type: start_type.as_u32(),
            };
            let report = execute_privileged_file_targets(
                wcleaner_core::Module::Autoruns,
                vec![target],
                &database,
                "service-add",
                wcleaner_core::AccountScope::Machine,
            )?;
            print_operation_output(&serde_json::json!({
                "service_name": name,
                "display_name": display_name,
                "binary_path": binary_path,
                "execution": report,
            }))?;
        }
        Command::Autoruns {
            command:
                AutorunsCommand::TaskAdd {
                    path,
                    name,
                    program,
                    arguments,
                    approve,
                    database,
                },
        } => {
            if !approve {
                return Err(approval_required(
                    "scheduled task additions require --approve after reviewing the exact task identity, program, and arguments",
                ));
            }
            if !wcleaner_windows::valid_scheduled_task_identity(&path, &name) {
                return Err(target_invalid(
                    "scheduled task path/name is empty, too long, or contains invalid characters",
                ));
            }
            wcleaner_windows::validate_scheduled_task_action(&program, &arguments)
                .map_err(target_invalid)?;
            let task_file = std::path::Path::new(r"C:\Windows\System32\Tasks")
                .join(path.trim_matches('\\'))
                .join(&name);
            if task_file.exists() {
                return Err(target_invalid(format!(
                    "scheduled task {path}{name} already exists; remove it before re-adding"
                )));
            }
            let target = wcleaner_core::CleanupTarget::ScheduledTaskAddition {
                task_path: path.clone(),
                task_name: name.clone(),
                action_program: program.clone(),
                action_arguments: arguments.clone(),
            };
            let report = execute_privileged_file_targets(
                wcleaner_core::Module::Autoruns,
                vec![target],
                &database,
                "scheduled-task-add",
                wcleaner_core::AccountScope::Machine,
            )?;
            print_operation_output(&serde_json::json!({
                "task_path": path,
                "task_name": name,
                "action_program": program,
                "trigger": "at-logon",
                "execution": report,
            }))?;
        }
        Command::Autoruns {
            command:
                AutorunsCommand::StartupFolderAdd {
                    name,
                    target_path,
                    arguments,
                    approve,
                    database,
                },
        } => {
            if !approve {
                return Err(approval_required(
                    "startup folder additions require --approve after reviewing the exact shortcut name, target, and arguments",
                ));
            }
            wcleaner_windows::valid_startup_link_name(&name).map_err(target_invalid)?;
            let startup_folder = wcleaner_windows::user_startup_folder()
                .filter(|folder| folder.is_dir())
                .ok_or_else(|| {
                    target_invalid(
                        "per-user startup folder is unavailable; machine-wide startup folder additions are not yet supported",
                    )
                })?;
            let target_file = std::path::Path::new(&target_path);
            if !target_file.is_absolute() || !target_file.is_file() {
                return Err(target_invalid(format!(
                    "shortcut target {target_path} must be an absolute path to an existing file"
                )));
            }
            let link_path = startup_folder.join(format!("{name}.lnk"));
            if link_path.exists() {
                return Err(target_invalid(format!(
                    "startup shortcut {} already exists; remove it before re-adding",
                    link_path.display()
                )));
            }
            let target = wcleaner_core::CleanupTarget::StartupFolderEntryAddition {
                name: name.clone(),
                link_path: link_path.display().to_string(),
                target_path: target_path.clone(),
                arguments: arguments.clone(),
            };
            let report = execute_privileged_file_targets(
                wcleaner_core::Module::Autoruns,
                vec![target],
                &database,
                "startup-folder-add",
                wcleaner_core::AccountScope::CurrentUser,
            )?;
            print_operation_output(&serde_json::json!({
                "startup_folder_addition": {
                    "name": name,
                    "link_path": link_path.display().to_string(),
                    "target_path": target_path,
                    "scope": "current-user",
                    "reversal": "delete the created shortcut or use autoruns remove on the new entry"
                },
                "execution": report,
            }))?;
        }
        Command::Autoruns {
            command:
                AutorunsCommand::ServiceSetStartType {
                    name,
                    start_type,
                    approve,
                    database,
                },
        } => {
            if !approve {
                return Err(approval_required(
                    "service start type changes require --approve after reviewing the exact service and desired start type",
                ));
            }
            if let Some(reason) = wcleaner_windows::service_protection_reason(&name) {
                return Err(target_invalid(format!(
                    "service {name} is protected as {reason}; start type changes are refused"
                )));
            }
            let desired_start_type = start_type.as_u32();
            let service_entry =
                wcleaner_windows::service_startup_entry(&name).ok_or_else(|| {
                    target_invalid(format!(
                        "service {name} was not found in the service inventory"
                    ))
                })?;
            let target = wcleaner_core::CleanupTarget::ServiceStartType {
                service_name: name.clone(),
                desired_start_type,
            };
            let report = execute_privileged_file_targets(
                wcleaner_core::Module::Autoruns,
                vec![target],
                &database,
                "service-start-type",
                wcleaner_core::AccountScope::Machine,
            )?;
            print_operation_output(&serde_json::json!({
                "service_name": name,
                "display_name": service_entry.name,
                "prior_enabled": service_entry.enabled,
                "prior_state_detail": service_entry.enabled_detail,
                "desired_start_type": desired_start_type,
                "execution": report,
            }))?;
        }
        Command::Autoruns {
            command:
                AutorunsCommand::Remove {
                    id,
                    approve,
                    database,
                },
        } => {
            if !approve {
                return Err(approval_required(
                    "startup removal requires --approve after reviewing the exact startup entry",
                ));
            }
            let entry = wcleaner_windows::enumerate_startup_entries()
                .into_iter()
                .find(|entry| entry.id == id)
                .ok_or_else(|| {
                    target_invalid("startup entry id was not found or was not unique")
                })?;
            let target = if let Some(registry_view) = entry.registry_view.clone() {
                wcleaner_core::CleanupTarget::StartupEntryRemoval {
                    startup_id: entry.id.clone(),
                    name: entry.name.clone(),
                    command: entry.command.clone(),
                    source: entry.source.clone(),
                    registry_view,
                    expected_enabled: entry.enabled,
                }
            } else if entry.source.starts_with("startup-folder:") {
                wcleaner_core::CleanupTarget::StartupFolderEntryRemoval {
                    startup_id: entry.id.clone(),
                    name: entry.name.clone(),
                    command: entry.command.clone(),
                    source: entry.source.clone(),
                    expected_enabled: entry.enabled,
                }
            } else {
                return Err(target_invalid(
                    "only registry Run/RunOnce and startup-folder entries support reversible removal",
                ));
            };
            let account_scope = if entry.account_scope == "machine" {
                wcleaner_core::AccountScope::Machine
            } else {
                wcleaner_core::AccountScope::CurrentUser
            };
            let report = execute_privileged_file_targets(
                wcleaner_core::Module::Autoruns,
                vec![target],
                &database,
                "startup-remove",
                account_scope,
            )?;
            print_operation_output(&serde_json::json!({
                "startup_id": entry.id,
                "removed": true,
                "execution": report,
            }))?;
        }
        Command::Picker { desktop_path } => {
            run_picker_launch(desktop_path)?;
        }
        Command::Settings { command } => {
            run_settings_command(command)?;
        }
        Command::Catalog { command } => {
            run_catalog_command(command)?;
        }
        Command::Update { command } => {
            run_update_command(command)?;
        }
        Command::Topics { query, full } => {
            run_help_command(query.as_deref(), full)?;
        }
        Command::Diagnostics { command } => match command {
            DiagnosticsCommand::Export {
                output,
                confirm_reviewed,
                database,
            } => {
                run_diagnostics_export(&output, confirm_reviewed, database.as_deref())?;
            }
        },
        Command::Tools { command } => {
            run_tools_command(command)?;
        }
        Command::Junk {
            command:
                JunkCommand::Clean {
                    root,
                    patterns,
                    exclusions,
                    max_depth,
                    max_entries,
                    min_age_days,
                    preset,
                    database,
                    approve,
                    approve_automatic_cleanup,
                    approval_fingerprint,
                    selected_cleanup_targets,
                },
        } => {
            if !approve || !approve_automatic_cleanup {
                return Err(approval_required(
                    "junk cleanup requires --approve and --approve-automatic-cleanup after reviewing scan output",
                ));
            }
            let preset_roots = expand_junk_presets(&preset)?;
            let mut roots = if root.is_empty() && preset_roots.is_empty() {
                let mut roots = Vec::new();
                if let Some(temp) = std::env::var_os("TEMP") {
                    roots.push(PathBuf::from(temp));
                }
                roots.push(PathBuf::from(r"C:\Windows\Temp"));
                roots
            } else {
                root
            };
            for preset_root in preset_roots {
                if !roots.contains(&preset_root) {
                    roots.push(preset_root);
                }
            }
            let patterns = if patterns.is_empty() {
                wcleaner_junk::default_patterns()
            } else {
                patterns
            };
            let scan_roots = roots
                .iter()
                .map(|path| {
                    wcleaner_scanner::FileScanRoot::owned_install_path(
                        path,
                        "explicit junk cleanup root",
                    )
                })
                .collect();
            let cancel_requested = cli_cancellation_token()?;
            let report = wcleaner_scanner::scan_file_roots(&wcleaner_scanner::FileScanOptions {
                roots: scan_roots,
                intensity: wcleaner_core::ScanIntensity::Safe,
                custom_exclusions: exclusions.clone(),
                max_depth,
                max_entries,
                cancel_after_entries: None,
                cancel_requested: Some(cancel_requested),
            });
            if report.cancelled {
                return Err(operation_cancelled(
                    "junk cleanup scan was cancelled; no cleanup mutation was started",
                ));
            }
            let preview =
                wcleaner_junk::build_junk_preview(&report, &patterns, &exclusions, min_age_days);
            let targets = select_automatic_cleanup_targets(
                &preview.automatic_targets,
                &selected_cleanup_targets,
            )?;
            require_reviewed_target_set(&targets, &approval_fingerprint, "junk cleanup")?;
            if targets.is_empty() {
                println!(
                    "{}",
                    serde_json::to_string_pretty(&serde_json::json!({
                        "status": "no_automatic_candidates",
                        "candidates_after_pattern_filter": preview.candidates.len(),
                        "manual_review_candidates": preview.manual_review_candidate_count(),
                    }))?
                );
                return Ok(());
            }
            let user_sid = wcleaner_windows::current_user_sid()
                .ok_or_else(|| anyhow::anyhow!("current user SID unavailable"))?;
            let now = std::time::SystemTime::now()
                .duration_since(std::time::UNIX_EPOCH)?
                .as_secs();
            let plan = wcleaner_core::OperationPlan {
                id: format!(
                    "cli-junk-clean-{}",
                    wcleaner_core::stable_hex_digest(
                        format!(
                            "{}|{now}|{user_sid}",
                            roots
                                .iter()
                                .map(|path| path.display().to_string())
                                .collect::<Vec<_>>()
                                .join(";")
                        )
                        .as_bytes()
                    )
                ),
                module: wcleaner_core::Module::JunkFiles,
                account_scope: infer_junk_account_scope(&roots),
                scan_intensity: Some(wcleaner_core::ScanIntensity::Safe),
                targets,
                requested_by_sid: user_sid.clone(),
                created_epoch_seconds: now,
            };
            let approval = wcleaner_core::Approval {
                operation_id: plan.id.clone(),
                plan_fingerprint: plan.fingerprint(),
                account_scope: plan.account_scope.clone(),
                granted_by_sid: user_sid,
                expires_epoch_seconds: wcleaner_core::approval_expiration_epoch_seconds(
                    now,
                    plan.targets.len(),
                ),
            };
            let mut executor = connect_elevated_executor(&plan, &approval, now)?;
            let mut store = wcleaner_storage::Store::open(&database)?;
            let cancellation = cli_cancellation_token()?;
            let report = wcleaner_engine::execute_plan(
                &mut store,
                &plan,
                &approval,
                &mut executor,
                &mut || cancellation.load(std::sync::atomic::Ordering::Relaxed),
                now,
            )?;
            print_operation_output(&report)?;
        }
        Command::Junk {
            command:
                JunkCommand::Scan {
                    root,
                    patterns,
                    exclusions,
                    max_depth,
                    max_entries,
                    min_age_days,
                    preset,
                    sort,
                    selected_cleanup_targets,
                },
        } => {
            let preset_roots = expand_junk_presets(&preset)?;
            let mut roots = if root.is_empty() && preset_roots.is_empty() {
                let mut roots = Vec::new();
                if let Some(temp) = std::env::var_os("TEMP") {
                    roots.push(PathBuf::from(temp));
                }
                roots.push(PathBuf::from(r"C:\Windows\Temp"));
                roots
            } else {
                root
            };
            for preset_root in preset_roots {
                if !roots.contains(&preset_root) {
                    roots.push(preset_root);
                }
            }
            let patterns = if patterns.is_empty() {
                wcleaner_junk::default_patterns()
            } else {
                patterns
            };
            let scan_roots = roots
                .iter()
                .map(|path| {
                    wcleaner_scanner::FileScanRoot::owned_install_path(
                        path,
                        "explicit junk scan root",
                    )
                })
                .collect();
            let cancel_requested = cli_cancellation_token()?;
            let report = wcleaner_scanner::scan_file_roots(&wcleaner_scanner::FileScanOptions {
                roots: scan_roots,
                intensity: wcleaner_core::ScanIntensity::Safe,
                custom_exclusions: exclusions.clone(),
                max_depth,
                max_entries,
                cancel_after_entries: None,
                cancel_requested: Some(cancel_requested),
            });
            let mut preview =
                wcleaner_junk::build_junk_preview(&report, &patterns, &exclusions, min_age_days);
            preview.sort_candidates(match sort {
                JunkScanSort::Size => wcleaner_junk::JunkPreviewSort::Size,
                JunkScanSort::Path => wcleaner_junk::JunkPreviewSort::Path,
            });
            let manual_review_candidate_count = preview.manual_review_candidate_count();
            let automatic_candidate_count = preview.automatic_candidate_count();
            let protected_documents_excluded = preview.protected_documents_excluded;
            let review_logical_bytes = preview.review_logical_bytes;
            let review_reclaimable_bytes = preview.review_reclaimable_bytes;
            let eligible_logical_bytes = preview.eligible_logical_bytes;
            let eligible_reclaimable_bytes = preview.eligible_reclaimable_bytes;
            let candidates = std::mem::take(&mut preview.candidates);
            let automatic_targets = std::mem::take(&mut preview.automatic_targets);
            let selected_targets =
                select_automatic_cleanup_targets(&automatic_targets, &selected_cleanup_targets)?;
            println!(
                "{}",
                serde_json::to_string_pretty(&serde_json::json!({
                    "roots": roots,
                    "patterns": patterns,
                    "min_age_days": min_age_days,
                    "exclusions": exclusions,
                    "candidates": candidates,
                    "approval_fingerprint": cleanup_target_set_fingerprint(&selected_targets),
                    "automatic_candidate_count": automatic_candidate_count,
                    "target_identity_preview": automatic_targets.iter().take(100).map(cleanup_target_identity).collect::<Vec<_>>(),
                    "selected_target_count": selected_targets.len(),
                    "selected_target_identities": selected_targets.iter().map(cleanup_target_identity).collect::<Vec<_>>(),
                    "candidate_count": candidates.len(),
                    "manual_review_candidate_count": manual_review_candidate_count,
                    "protected_documents_excluded": protected_documents_excluded,
                    "reclaimable_bytes": eligible_reclaimable_bytes,
                    "eligible_logical_bytes": eligible_logical_bytes,
                    "eligible_reclaimable_bytes": eligible_reclaimable_bytes,
                    "review_logical_bytes": review_logical_bytes,
                    "review_reclaimable_bytes": review_reclaimable_bytes,
                    "issues": report.issues,
                    "truncated": report.truncated,
                    "cancelled": report.cancelled,
                    "read_only": true
                }))?
            );
        }
        Command::Trace {
            command:
                TraceCommand::Snapshot {
                    root,
                    output,
                    max_entries,
                },
        } => {
            let snapshot = wcleaner_scanner::snapshot_file_tree(&root, max_entries);
            std::fs::write(&output, serde_json::to_string_pretty(&snapshot)?)
                .with_context(|| format!("failed to write {}", output.display()))?;
        }
        Command::Trace {
            command: TraceCommand::Diff { before, after },
        } => {
            let before: wcleaner_scanner::FileSystemSnapshot =
                serde_json::from_str(&std::fs::read_to_string(&before)?)?;
            let after: wcleaner_scanner::FileSystemSnapshot =
                serde_json::from_str(&std::fs::read_to_string(&after)?)?;
            let diff = wcleaner_scanner::diff_file_snapshots(&before, &after);
            println!("{}", serde_json::to_string_pretty(&diff)?);
        }
        Command::Trace {
            command: TraceCommand::RegistrySnapshot { key, view, output },
        } => {
            let io = wcleaner_windows::WindowsRegistryBackupIo::default();
            let snapshot =
                wcleaner_backup::registry::RegistryBackupIo::snapshot_key(&io, &view.into(), &key)
                    .map_err(anyhow::Error::msg)?;
            std::fs::write(&output, serde_json::to_string_pretty(&snapshot)?)
                .with_context(|| format!("failed to write {}", output.display()))?;
        }
        Command::Trace {
            command: TraceCommand::RegistryDiff { before, after },
        } => {
            let before: wcleaner_backup::registry::RegistryKeySnapshot =
                serde_json::from_str(&std::fs::read_to_string(&before)?)?;
            let after: wcleaner_backup::registry::RegistryKeySnapshot =
                serde_json::from_str(&std::fs::read_to_string(&after)?)?;
            let diff = wcleaner_backup::registry::diff_registry_snapshots(&before, &after);
            println!("{}", serde_json::to_string_pretty(&diff)?);
        }
        Command::Trace {
            command: TraceCommand::PauseCapture { artifact_root },
        } => {
            write_capture_control_request(&artifact_root, "pause")?;
        }
        Command::Trace {
            command: TraceCommand::ResumeCapture { artifact_root },
        } => {
            write_capture_control_request(&artifact_root, "resume")?;
        }
        Command::Trace {
            command: TraceCommand::CancelCapture { artifact_root },
        } => {
            write_capture_control_request(&artifact_root, "cancel")?;
        }
        Command::Trace {
            command: TraceCommand::ReconcileCapture { artifact_root },
        } => {
            run_reconcile_capture(&artifact_root)?;
        }
        Command::Trace {
            command:
                TraceCommand::MonitorInstaller {
                    log_id,
                    display_name,
                    product_id,
                    artifact_root,
                    exclude_file_root,
                    exclude_registry_root,
                    exclude_process_name,
                    exclude_process_path,
                    include_process_path,
                    use_elevated_worker,
                    installer,
                },
        } => {
            let millis = std::time::SystemTime::now()
                .duration_since(std::time::UNIX_EPOCH)
                .map(|duration| duration.as_millis())
                .unwrap_or_default();
            let log_id =
                log_id.unwrap_or_else(|| format!("monitor-{millis}-{}", std::process::id()));
            let display_name = display_name.unwrap_or_else(|| {
                installer
                    .first()
                    .and_then(|program| {
                        std::path::Path::new(program)
                            .file_stem()
                            .map(|stem| stem.to_string_lossy().into_owned())
                    })
                    .filter(|name| !name.trim().is_empty())
                    .unwrap_or_else(|| "Monitored installer".to_string())
            });
            run_trace_capture(TraceCaptureRunOptions {
                log_id,
                display_name,
                artifact_root_override: artifact_root,
                post_install_capture_seconds: 0,
                scope_root: None,
                registry_scope: Vec::new(),
                broad_capture: true,
                product_id,
                exclude_file_root,
                exclude_registry_root,
                exclude_process_name,
                exclude_process_path,
                include_process_path,
                scope_process_pid: None,
                scope_include_descendants: true,
                scope_to_installer: true,
                use_elevated_worker,
                installer,
            })?;
        }
        Command::Trace {
            command:
                TraceCommand::CaptureRun {
                    log_id,
                    display_name,
                    artifact_root,
                    post_install_capture_seconds,
                    scope_root,
                    registry_scope,
                    broad_capture,
                    product_id,
                    exclude_file_root,
                    exclude_registry_root,
                    exclude_process_name,
                    exclude_process_path,
                    include_process_path,
                    scope_process_pid,
                    scope_include_descendants,
                    scope_to_installer,
                    use_elevated_worker,
                    installer,
                },
        } => {
            run_trace_capture(TraceCaptureRunOptions {
                log_id,
                display_name,
                artifact_root_override: artifact_root,
                post_install_capture_seconds,
                scope_root,
                registry_scope,
                broad_capture,
                product_id,
                exclude_file_root,
                exclude_registry_root,
                exclude_process_name,
                exclude_process_path,
                include_process_path,
                scope_process_pid,
                scope_include_descendants,
                scope_to_installer,
                use_elevated_worker,
                installer,
            })?;
        }
        Command::Trace {
            command:
                TraceCommand::Rename {
                    log_id,
                    display_name,
                },
        } => {
            let library = wcleaner_trace_library::TraceLibrary::new(default_trace_library_root());
            let summary = library
                .rename(&log_id, &display_name)
                .map_err(|error| target_invalid(format!("rename failed: {error}")))?;
            println!("{}", serde_json::to_string_pretty(&summary)?);
        }
        Command::Trace {
            command: TraceCommand::SetIcon { log_id, path },
        } => {
            use std::io::Read as _;

            let file = std::fs::File::open(&path)
                .map_err(|error| target_invalid(format!("icon file unreadable: {error}")))?;
            let mut bytes = Vec::new();
            file.take(wcleaner_trace_library::MAX_TRACE_ICON_BYTES as u64 + 1)
                .read_to_end(&mut bytes)
                .map_err(|error| target_invalid(format!("icon file unreadable: {error}")))?;
            let format = match std::path::Path::new(&path)
                .extension()
                .and_then(|ext| ext.to_str())
                .map(|ext| ext.to_ascii_lowercase())
                .as_deref()
            {
                Some("png") => wcleaner_trace_library::TraceIconFormat::Png,
                Some("ico") => wcleaner_trace_library::TraceIconFormat::Ico,
                _ => {
                    return Err(target_invalid(
                        "icon path must end in .png or .ico; the library validates content before storage",
                    ));
                }
            };
            let library = wcleaner_trace_library::TraceLibrary::new(default_trace_library_root());
            let summary = library
                .set_icon(&log_id, format, &bytes)
                .map_err(|error| target_invalid(format!("set icon failed: {error}")))?;
            println!("{}", serde_json::to_string_pretty(&summary)?);
        }
        Command::Trace {
            command: TraceCommand::ClearIcon { log_id },
        } => {
            let library = wcleaner_trace_library::TraceLibrary::new(default_trace_library_root());
            let summary = library
                .clear_icon(&log_id)
                .map_err(|error| target_invalid(format!("clear icon failed: {error}")))?;
            println!("{}", serde_json::to_string_pretty(&summary)?);
        }
        Command::Trace {
            command: TraceCommand::Delete { log_id, confirm },
        } => {
            if !confirm {
                return Err(approval_required(
                    "trace log deletion is permanent and requires --confirm",
                ));
            }
            let library = wcleaner_trace_library::TraceLibrary::new(default_trace_library_root());
            let removed = library
                .delete(&log_id)
                .map_err(|error| target_invalid(format!("delete failed: {error}")))?;
            println!(
                "{}",
                serde_json::to_string_pretty(&serde_json::json!({
                    "log_id": log_id,
                    "deleted": removed,
                }))?
            );
        }
        Command::Trace {
            command:
                TraceCommand::Export {
                    log_id,
                    output,
                    zip,
                    html,
                    text,
                },
        } => {
            let library = wcleaner_trace_library::TraceLibrary::new(default_trace_library_root());
            let report_formats = [zip, html, text]
                .into_iter()
                .filter(|selected| *selected)
                .count();
            if report_formats > 1 {
                return Err(target_invalid(
                    "--zip, --html, and --text are mutually exclusive",
                ));
            }
            let (bytes, format) = if zip {
                (
                    library
                        .export_zip_archive(&log_id)
                        .map_err(|error| target_invalid(format!("export failed: {error}")))?,
                    "zip",
                )
            } else if html {
                (
                    library
                        .export_html(&log_id)
                        .map_err(|error| target_invalid(format!("export failed: {error}")))?
                        .into_bytes(),
                    "html",
                )
            } else if text {
                (
                    library
                        .export_text(&log_id)
                        .map_err(|error| target_invalid(format!("export failed: {error}")))?
                        .into_bytes(),
                    "text",
                )
            } else {
                (
                    library
                        .export_archive(&log_id)
                        .map_err(|error| target_invalid(format!("export failed: {error}")))?,
                    "json",
                )
            };
            std::fs::write(&output, &bytes)?;
            println!(
                "{}",
                serde_json::to_string_pretty(&serde_json::json!({
                    "log_id": log_id,
                    "exported": output.display().to_string(),
                    "bytes": bytes.len(),
                    "format": format,
                    "zip": zip,
                }))?
            );
        }
        Command::Trace {
            command: TraceCommand::Import { archive },
        } => {
            let library = wcleaner_trace_library::TraceLibrary::new(default_trace_library_root());
            let metadata = std::fs::metadata(&archive).map_err(|error| {
                target_invalid(format!(
                    "failed to inspect trace archive {}: {error}",
                    archive.display()
                ))
            })?;
            if metadata.len() > wcleaner_trace_library::MAX_TRACE_ARCHIVE_BYTES {
                return Err(target_invalid(format!(
                    "trace archive {} exceeds the {} byte archive size limit",
                    archive.display(),
                    wcleaner_trace_library::MAX_TRACE_ARCHIVE_BYTES
                )));
            }
            use std::io::Read as _;

            let file = std::fs::File::open(&archive).map_err(|error| {
                target_invalid(format!(
                    "failed to read trace archive {}: {error}",
                    archive.display()
                ))
            })?;
            let mut bytes = Vec::new();
            file.take(wcleaner_trace_library::MAX_TRACE_ARCHIVE_BYTES + 1)
                .read_to_end(&mut bytes)
                .map_err(|error| {
                    target_invalid(format!(
                        "failed to read trace archive {}: {error}",
                        archive.display()
                    ))
                })?;
            if bytes.len() as u64 > wcleaner_trace_library::MAX_TRACE_ARCHIVE_BYTES {
                return Err(target_invalid(format!(
                    "trace archive {} exceeds the {} byte archive size limit",
                    archive.display(),
                    wcleaner_trace_library::MAX_TRACE_ARCHIVE_BYTES
                )));
            }
            let is_zip = archive
                .extension()
                .is_some_and(|extension| extension.to_string_lossy().eq_ignore_ascii_case("zip"));
            let summary = if is_zip {
                library
                    .import_zip_archive(&bytes)
                    .map_err(|error| target_invalid(format!("import failed: {error}")))?
            } else {
                library
                    .import_archive(&bytes)
                    .map_err(|error| target_invalid(format!("import failed: {error}")))?
            };
            println!("{}", serde_json::to_string_pretty(&summary)?);
        }
        Command::Trace {
            command:
                TraceCommand::Logs {
                    query,
                    export,
                    output,
                },
        } => {
            let library = wcleaner_trace_library::TraceLibrary::new(default_trace_library_root());
            let logs = if let Some(query) = query.as_deref() {
                library
                    .search(query)
                    .map_err(|error| anyhow::anyhow!(error.to_string()))?
            } else {
                library
                    .list()
                    .map_err(|error| anyhow::anyhow!(error.to_string()))?
            };
            match (export.as_deref(), output) {
                (Some(format), Some(output)) => {
                    let export_format = match format {
                        "txt" => wcleaner_exporters::InventoryExportFormat::Txt,
                        "html" => wcleaner_exporters::InventoryExportFormat::Html,
                        _ => wcleaner_exporters::InventoryExportFormat::Xls,
                    };
                    wcleaner_exporters::write_trace_list_report(
                        &output,
                        logs.iter(),
                        export_format,
                    )
                    .with_context(|| {
                        format!("failed to create new trace report {}", output.display())
                    })?;
                    let format_label = format;
                    println!(
                        "{}",
                        serde_json::to_string_pretty(&serde_json::json!({
                            "exported": output.display().to_string(),
                            "row_count": logs.len(),
                            "format": format_label,
                        }))?
                    );
                }
                (None, None) => {
                    println!("{}", serde_json::to_string_pretty(&logs)?);
                }
                _ => {
                    return Err(target_invalid(
                        "trace log export requires both --export and --output",
                    ));
                }
            }
        }
        Command::Trace {
            command:
                TraceCommand::PlanUninstall {
                    log_id,
                    log_name,
                    library,
                    mode,
                    select,
                },
        } => {
            let library = wcleaner_trace_library::TraceLibrary::new(&library);
            let log_id = resolve_trace_log_id(&library, log_id.as_deref(), log_name.as_deref())?;
            let bytes = library
                .export_archive(&log_id)
                .map_err(|error| target_invalid(format!("trace log unavailable: {error}")))?;
            let log = wcleaner_trace_library::decode_trace_log(&bytes)
                .map_err(|error| target_invalid(format!("trace log invalid: {error}")))?;
            let selected_sequences = validate_trace_mode_selection(&log, &mode, &select, false)?;
            let plan = plan_traced_uninstall(&log, &mode, &selected_sequences);
            let catalog_query = wcleaner_catalog_matching::InstalledProgramQuery {
                product_id: log.product_id.clone(),
                display_name: log.display_name.clone(),
                version: log.version.clone(),
                locale: None,
                architecture: Some(log.normalized_trace.architecture.clone()),
            };
            let catalog_match = catalog_evidence::for_query(
                &catalog_query,
                &catalog_trust_store_path(),
                &catalog_cache_root(),
            );
            let capture_incomplete_records = log
                .normalized_trace
                .records
                .iter()
                .filter(|record| {
                    record
                        .review_reasons
                        .contains(&wcleaner_tracing::ReviewReason::CaptureIncomplete)
                })
                .count();
            println!(
                "{}",
                serde_json::to_string_pretty(&serde_json::json!({
                    "read_only": true,
                    "log_id": log.log_id,
                    "display_name": log.display_name,
                    "mode": mode,
                    "selected_sequences": selected_sequences,
                    "custom_selection_note": if mode == "custom" && select.is_empty() {
                        "custom mode without --select is a read-only review of selectable records; execution requires exact sequences"
                    } else {
                        ""
                    },
                    "catalog_match": catalog_match,
                    "schema_complete_replay": log.normalized_trace.replay,
                    "capture_incomplete_records": capture_incomplete_records,
                    "capture_incomplete_warning": if capture_incomplete_records > 0 {
                        "capture was incomplete: coverage is partial, but captured records remain accurate evidence; complete mode refuses them, advanced/custom may execute them after review"
                    } else {
                        ""
                    },
                    "automatic_deletion_target_count": plan.deletion_targets.len(),
                    "automatic_records": plan.automatic_records,
                    "review_records": plan.review_records,
                    "blocked_records": plan.blocked_records,
                    "unresolvable_records": plan.unresolvable_records,
                    "semantics": "only Create records with Automatic disposition become deletion candidates; modify/delete/rename of pre-existing state is never automatically reverted; trace records are data, revalidated against live machine state before any mutation",
                }))?
            );
        }
        Command::Trace {
            command:
                TraceCommand::ExecuteUninstall {
                    log_id,
                    log_name,
                    database,
                    approve,
                    library,
                    mode,
                    select,
                },
        } => {
            if !approve {
                return Err(approval_required(
                    "traced uninstall execution requires --approve after reviewing the read-only plan output for the exact log",
                ));
            }
            let library = wcleaner_trace_library::TraceLibrary::new(&library);
            let log_id = resolve_trace_log_id(&library, log_id.as_deref(), log_name.as_deref())?;
            let bytes = library
                .export_archive(&log_id)
                .map_err(|error| target_invalid(format!("trace log unavailable: {error}")))?;
            let log = wcleaner_trace_library::decode_trace_log(&bytes)
                .map_err(|error| target_invalid(format!("trace log invalid: {error}")))?;
            let selected_sequences = validate_trace_mode_selection(&log, &mode, &select, true)?;
            let plan = plan_traced_uninstall(&log, &mode, &selected_sequences);
            if !plan.unresolvable_records.is_empty() || !plan.blocked_records.is_empty() {
                return Err(blocked_by_state(format!(
                    "trace log {} has {} blocked and {} unresolvable record(s); execution refused rather than guessing",
                    log.log_id,
                    plan.blocked_records.len(),
                    plan.unresolvable_records.len()
                )));
            }
            if plan.deletion_targets.is_empty() {
                return Err(target_invalid(
                    "trace log has no deletion targets for the selected mode/records",
                ));
            }
            // Reconcile later modifications before any mutation: every trace
            // record is untrusted input revalidated against live state.
            let (mut deletion_targets, reconciled_reviews) =
                reconcile_traced_targets(&plan.deletion_targets, &plan.automatic_records);
            if deletion_targets.is_empty() {
                return Err(blocked_by_state(format!(
                    "every traced target was reconciled into review ({}); nothing executed rather than guessing",
                    reconciled_reviews.len()
                )));
            }
            sort_traced_targets_deepest_first(&mut deletion_targets);
            let post_check_targets = deletion_targets.clone();
            let report = execute_privileged_file_targets(
                wcleaner_core::Module::TracedPrograms,
                deletion_targets,
                &database,
                "traced-uninstall",
                wcleaner_core::AccountScope::CurrentUser,
            )?;
            let residues = post_check_targets
                .iter()
                .filter(|target| traced_target_still_present(target))
                .collect::<Vec<_>>();
            let item_outcomes = traced_operation_item_outcomes(&database, &report.operation_id)?;
            print_operation_output(&serde_json::json!({
                "log_id": log.log_id,
                "display_name": log.display_name,
                "mode": mode,
                "selected_sequences": selected_sequences,
                "review_records_not_executed": plan.review_records.len(),
                "reconciled_into_review": reconciled_reviews,
                "execution": report,
                "items": item_outcomes,
                "post_execution_residues": residues,
                "residue_count": residues.len(),
                "note": "review records require manual inspection; they were not executed; residues are targets still present after execution (for example locked files deferred for restart)",
            }))?;
        }
        Command::Scan {
            command:
                ScanCommand::Files {
                    root,
                    intensity,
                    max_depth,
                    max_entries,
                    exclusions,
                },
        } => {
            let cancel_requested = cli_cancellation_token()?;
            let report = wcleaner_scanner::scan_file_roots(&wcleaner_scanner::FileScanOptions {
                roots: vec![wcleaner_scanner::FileScanRoot::owned_install_path(
                    &root,
                    "explicit CLI scan root",
                )],
                intensity: intensity.into(),
                custom_exclusions: exclusions.clone(),
                max_depth,
                max_entries,
                cancel_after_entries: None,
                cancel_requested: Some(cancel_requested),
            });
            print_operation_output(&report)?;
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
                    exclusions,
                },
        } => {
            let cancel_requested = cli_cancellation_token()?;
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
                    custom_exclusions: exclusions.clone(),
                    max_depth,
                    max_entries,
                    cancel_after_entries: None,
                    cancel_requested: Some(cancel_requested),
                },
            );
            print_operation_output(&report)?;
        }

        Command::WindowsHistory {
            command:
                PrivacyHistoryCommand::Clean {
                    category,
                    database,
                    approve,
                    approval_fingerprint,
                    selected_cleanup_targets,
                    registry_fixture_root,
                },
        } => {
            if !approve {
                return Err(approval_required(
                    "Windows history cleanup requires --approve after reviewing the exact category",
                ));
            }
            let registry_roots = privacy_registry_roots(registry_fixture_root.as_deref())?;
            let definitions = windows_privacy_category_definitions();
            let Some(definition) = definitions
                .iter()
                .find(|definition| definition.name == category)
            else {
                return Err(target_invalid(format!(
                    "unsupported Windows history category: {category}"
                )));
            };
            let mut path_for_output = None;
            let mut excluded_target_count = 0usize;
            let exact_targets = if let Some(collection) =
                windows_registry_privacy_targets(&category, &registry_roots)?
            {
                collection.targets
            } else {
                let WindowsPrivacyCategoryLocation::Directory { variable, relative } =
                    definition.location
                else {
                    return Err(target_invalid(format!(
                        "unsupported Windows history category: {category}"
                    )));
                };
                match std::env::var_os(variable) {
                    None => Vec::new(),
                    Some(base) => {
                        let path = PathBuf::from(base).join(relative);
                        path_for_output = Some(path.clone());
                        if !path.exists() {
                            Vec::new()
                        } else {
                            let selection = privacy_cleanup_targets_for_path(&path)?;
                            excluded_target_count = selection.exclusions.len();
                            selection.targets
                        }
                    }
                }
            };
            let targets =
                select_automatic_cleanup_targets(&exact_targets, &selected_cleanup_targets)?;
            require_reviewed_target_set(
                &targets,
                &approval_fingerprint,
                "Windows history cleanup",
            )?;
            if targets.is_empty() {
                println!(
                    "{}",
                    serde_json::to_string_pretty(&serde_json::json!({
                        "status": "already_clear",
                        "category": category,
                        "path": path_for_output,
                        "excluded_target_count": excluded_target_count,
                        "retention_warning": definition.retention_warning,
                    }))?
                );
                return Ok(());
            }
            let target_count = targets.len();
            let report = execute_privileged_file_targets(
                wcleaner_core::Module::WindowsHistory,
                targets,
                &database,
                "cli-windows-history-clean",
                wcleaner_core::AccountScope::CurrentUser,
            )?;
            print_operation_output(&serde_json::json!({
                "category": category,
                "approved_targets": target_count,
                "excluded_target_count": excluded_target_count,
                "retention_warning": definition.retention_warning,
                "report": report,
            }))?;
        }
        Command::OfficeHistory {
            command:
                PrivacyHistoryCommand::Clean {
                    category,
                    database,
                    approve,
                    approval_fingerprint,
                    selected_cleanup_targets,
                    registry_fixture_root,
                },
        } => {
            if !approve {
                return Err(approval_required(
                    "Office history cleanup requires --approve after reviewing the exact category",
                ));
            }
            let registry_roots = privacy_registry_roots(registry_fixture_root.as_deref())?;
            let office_inventory = wcleaner_windows::inventory_office_installations_under(
                &office_machine_registry_base(&registry_roots),
            );
            let office_detected = !office_inventory.installations.is_empty();
            let targets = select_automatic_cleanup_targets(
                &office_history_targets(&category, &registry_roots)?,
                &selected_cleanup_targets,
            )?;
            require_reviewed_target_set(&targets, &approval_fingerprint, "Office history cleanup")?;
            if targets.is_empty() {
                println!(
                    "{}",
                    serde_json::to_string_pretty(&serde_json::json!({
                        "status": "already_clear",
                        "category": category,
                        "office_detected": office_detected,
                        "office_inventory_issues": office_inventory.issues,
                    }))?
                );
                return Ok(());
            }
            let running = wcleaner_windows::office_processes_running();
            if !running.is_empty() {
                return Err(blocked_by_state(format!(
                    "Office cleanup is blocked while Office processes are running: {:?}",
                    running
                        .iter()
                        .map(|process| process.process_id)
                        .collect::<Vec<_>>()
                )));
            }
            let target_count = targets.len();
            if !wcleaner_windows::office_processes_running().is_empty() {
                return Err(blocked_by_state(
                    "Office started before cleanup; operation was not executed",
                ));
            }
            let report = execute_privileged_file_targets(
                wcleaner_core::Module::OfficeHistory,
                targets,
                &database,
                "cli-office-history-clean",
                wcleaner_core::AccountScope::CurrentUser,
            )?;
            print_operation_output(&serde_json::json!({
                "category": category,
                "approved_targets": target_count,
                "office_detected": office_detected,
                "report": report,
            }))?;
        }
        Command::WindowsHistory {
            command:
                PrivacyHistoryCommand::Scan {
                    category,
                    max_depth,
                    max_entries,
                    selected_cleanup_targets,
                    registry_fixture_root,
                },
        } => {
            if category.is_none() && !selected_cleanup_targets.is_empty() {
                return Err(target_invalid(
                    "--cleanup-target requires --category so the reviewed target set is unambiguous",
                ));
            }
            let registry_roots = privacy_registry_roots(registry_fixture_root.as_deref())?;
            let mut definitions = windows_privacy_category_definitions();
            if let Some(filter) = category.as_deref() {
                if !definitions
                    .iter()
                    .any(|definition| definition.name == filter)
                {
                    return Err(target_invalid(format!(
                        "unsupported Windows history category: {filter}"
                    )));
                }
                definitions.retain(|definition| definition.name == filter);
            }
            let cancel_requested = cli_cancellation_token()?;
            let mut output = Vec::new();
            for definition in &definitions {
                output.push(measure_windows_privacy_category(
                    definition,
                    &registry_roots,
                    max_depth,
                    max_entries,
                    &selected_cleanup_targets,
                    Some(cancel_requested.clone()),
                )?);
            }
            print_operation_output(&output)?;
        }
        Command::OfficeHistory {
            command:
                PrivacyHistoryCommand::Scan {
                    category,
                    max_depth,
                    max_entries,
                    selected_cleanup_targets,
                    registry_fixture_root,
                },
        } => {
            if category.is_none() && !selected_cleanup_targets.is_empty() {
                return Err(target_invalid(
                    "--cleanup-target requires --category so the reviewed target set is unambiguous",
                ));
            }
            if let Some(filter) = category.as_deref()
                && !matches!(filter, "office-recent" | "file-mru")
            {
                return Err(target_invalid(format!(
                    "unsupported Office history category: {filter}"
                )));
            }
            let registry_roots = privacy_registry_roots(registry_fixture_root.as_deref())?;
            let include_file_category = category
                .as_deref()
                .is_none_or(|filter| filter == "office-recent");
            let include_file_mru = category
                .as_deref()
                .is_none_or(|filter| filter == "file-mru");
            let empty_selections = Vec::new();
            let file_selections = if category.as_deref() == Some("office-recent") {
                selected_cleanup_targets.as_slice()
            } else {
                empty_selections.as_slice()
            };
            let cancel_requested = cli_cancellation_token()?;
            let file_categories = if include_file_category {
                let path = std::env::var_os("APPDATA")
                    .map(|base| PathBuf::from(base).join(r"Microsoft\Office\Recent"));
                vec![measure_privacy_file_category(
                    "office-recent",
                    path,
                    "Clears Office Recent shortcut history only; original documents are not cleanup targets. Office may recreate entries as documents are opened, and cloud/account-linked document history is outside this category.",
                    max_depth,
                    max_entries,
                    file_selections,
                    Some(cancel_requested),
                )?]
            } else {
                Vec::new()
            };
            let office_user_base = office_user_registry_base(&registry_roots);
            let registry_mru_keys = if include_file_mru {
                wcleaner_windows::discover_office_mru_registry_keys_under(&office_user_base)
                    .map_err(|error| {
                        target_invalid(format!("Office MRU registry enumeration failed: {error}"))
                    })?
            } else {
                Vec::new()
            };
            let file_mru_targets = if include_file_mru {
                office_file_mru_targets_from_keys(&registry_mru_keys)?
            } else {
                Vec::new()
            };
            let selected_file_mru_targets = if category.as_deref() == Some("file-mru") {
                select_automatic_cleanup_targets(&file_mru_targets, &selected_cleanup_targets)?
            } else {
                file_mru_targets.clone()
            };
            let office_inventory = wcleaner_windows::inventory_office_installations_under(
                &office_machine_registry_base(&registry_roots),
            );
            let office_installation_count = office_inventory.installations.len();
            let office_running_processes = wcleaner_windows::office_processes_running();
            print_operation_output(&serde_json::json!({
                "account_scope": "current_user",
                "file_categories": file_categories,
                "registry_mru_keys": registry_mru_keys,
                "office_installations": office_inventory.installations,
                "office_inventory_issues": office_inventory.issues,
                "office_detected": office_installation_count > 0,
                "office_detection_status": if office_installation_count > 0 { "detected" } else { "not_detected" },
                "supported_office_versions": wcleaner_windows::office_version_support_matrix(),
                "supported_office_applications": wcleaner_windows::office_supported_mru_applications(),
                "file_mru_scope": "supported Office versions and Word/Excel/PowerPoint/Access only; unsupported discoveries are inventory-only and non-history values such as Max Display are preserved",
                "file_mru_approval_fingerprint": cleanup_target_set_fingerprint(&selected_file_mru_targets),
                "file_mru_target_count": selected_file_mru_targets.len(),
                "file_mru_automatic_candidate_count": file_mru_targets.len(),
                "file_mru_target_identity_preview": file_mru_targets.iter().take(100).map(cleanup_target_identity).collect::<Vec<_>>(),
                "file_mru_selected_target_identities": selected_file_mru_targets.iter().map(cleanup_target_identity).collect::<Vec<_>>(),
                "office_running": !office_running_processes.is_empty(),
                "running_process_ids": office_running_processes.iter().map(|process| process.process_id).collect::<Vec<_>>(),
                "delete_blocked_when_running": true,
                "registry_values_enumerated": true,
                "content_enumerated": false,
                "read_only": true,
            }))?;
        }
        Command::History {
            command:
                HistoryCommand::List {
                    database,
                    limit,
                    include_targets,
                    vault,
                },
        } => {
            let store = wcleaner_storage::ReadOnlyStore::open_existing(&database)
                .map_err(|error| target_invalid(error.to_string()))?;
            let mut output = if include_targets {
                export_history(&store.operation_history(limit)?, true)
            } else {
                export_history_summaries(&store.operation_history_summaries(limit)?)
            };
            let vault = resolve_backup_vault(vault)?;
            attach_backup_links(&mut output, &vault)?;
            attach_journal_evidence(&store, &mut output, include_targets)?;
            println!("{}", serde_json::to_string_pretty(&output)?);
        }
        Command::History {
            command:
                HistoryCommand::Details {
                    database,
                    operation_id,
                    include_targets,
                    vault,
                },
        } => {
            let store = wcleaner_storage::ReadOnlyStore::open_existing(&database)
                .map_err(|error| target_invalid(error.to_string()))?;
            let record = store
                .operation_history_record(&operation_id)?
                .ok_or_else(|| {
                    target_invalid(format!("operation id not found in history: {operation_id}"))
                })?;
            let mut output = export_history(&[record], include_targets);
            let vault = resolve_backup_vault(vault)?;
            attach_backup_links(&mut output, &vault)?;
            attach_journal_evidence(&store, &mut output, include_targets)?;
            println!("{}", serde_json::to_string_pretty(&output[0])?);
        }
        Command::History {
            command:
                HistoryCommand::Export {
                    database,
                    format,
                    output,
                    vault,
                    limit,
                    include_targets,
                },
        } => {
            let store = wcleaner_storage::ReadOnlyStore::open_existing(&database)
                .map_err(|error| target_invalid(error.to_string()))?;
            let mut export = if include_targets {
                export_history(&store.operation_history(limit)?, true)
            } else {
                export_history_summaries(&store.operation_history_summaries(limit)?)
            };
            let vault = resolve_backup_vault(vault)?;
            attach_backup_links(&mut export, &vault)?;
            attach_journal_evidence(&store, &mut export, include_targets)?;
            match format {
                ExportFormat::Json => {
                    std::fs::write(&output, serde_json::to_string_pretty(&export)?)?;
                }
                ExportFormat::Txt => {
                    std::fs::write(&output, history_text(&export))?;
                }
                ExportFormat::Html => {
                    std::fs::write(&output, history_table_export(&export, true))?;
                }
                ExportFormat::Xls => {
                    std::fs::write(&output, history_table_export(&export, false))?;
                }
            }
        }
        Command::History {
            command:
                HistoryCommand::PurgeOlderThan {
                    database,
                    days,
                    confirm,
                },
        } => {
            if !confirm {
                return Err(approval_required(
                    "history retention purge requires --confirm after reviewing that terminal operation history will be deleted",
                ));
            }
            if !database.is_file() {
                return Err(target_invalid(format!(
                    "history database does not exist: {}",
                    database.display()
                )));
            }
            let now = std::time::SystemTime::now()
                .duration_since(std::time::UNIX_EPOCH)?
                .as_secs();
            let retention_seconds = days
                .checked_mul(86_400)
                .ok_or_else(|| target_invalid("history retention day count is too large"))?;
            let cutoff = now.saturating_sub(retention_seconds);
            let mut store = wcleaner_storage::Store::open(&database)?;
            let report = store.purge_operation_history_older_than(cutoff)?;
            println!(
                "{}",
                serde_json::to_string_pretty(&serde_json::json!({
                    "database": database,
                    "cutoff_epoch_seconds": cutoff,
                    "purged_count": report.purged_operation_ids.len(),
                    "retained_unfinished_count": report.retained_unfinished_operation_ids.len(),
                    "report": report,
                }))?
            );
        }
        Command::Recover {
            command:
                RecoverCommand::Plan {
                    database,
                    operation_id,
                },
        } => {
            let store = wcleaner_storage::ReadOnlyStore::open_existing(&database)
                .map_err(|error| target_invalid(error.to_string()))?;
            let plan = store
                .operation_plan(&operation_id)?
                .ok_or_else(|| target_invalid(format!("operation is missing: {operation_id}")))?;
            let history = store.operation_history_record(&operation_id)?;
            println!(
                "{}",
                serde_json::to_string_pretty(&serde_json::json!({
                    "operation_id": operation_id,
                    "state": history.as_ref().map(|record| record.state.as_str()),
                    "plan_fingerprint": plan.fingerprint(),
                    "plan": plan,
                    "items": history.map(|record| record.items.iter().map(|item| serde_json::json!({
                        "item_key": item.item_key,
                        "state": item.state,
                        "updated_epoch_seconds": item.updated_epoch_seconds,
                    })).collect::<Vec<_>>()),
                    "read_only": true,
                }))?
            );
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
        Command::Recover {
            command:
                RecoverCommand::Resume {
                    database,
                    operation_id,
                    approve,
                    approval_seconds,
                },
        } => {
            if !approve {
                return Err(approval_required(
                    "resuming an interrupted cleanup requires --approve after reviewing the plan",
                ));
            }
            let mut store = wcleaner_storage::Store::open(&database)?;
            let now = std::time::SystemTime::now()
                .duration_since(std::time::UNIX_EPOCH)
                .map(|duration| duration.as_secs())
                .unwrap_or(0);
            let plan = store
                .operation_plan(&operation_id)?
                .ok_or_else(|| target_invalid(format!("operation is missing: {operation_id}")))?;
            if plan.targets.iter().any(|target| {
                matches!(
                    target,
                    wcleaner_core::CleanupTarget::SecureErasure { .. }
                        | wcleaner_core::CleanupTarget::FreeSpaceWipe { .. }
                        | wcleaner_core::CleanupTarget::JunkFile { .. }
                )
            }) {
                return Err(target_invalid(
                    "permanent deletion cannot be resumed automatically; review the target and start a new explicit operation with fresh confirmation",
                ));
            }
            wcleaner_engine::validate_restart_resume_ready(&store, &operation_id)
                .map_err(engine_execution_error)?;
            let user_sid = wcleaner_windows::current_user_sid()
                .ok_or_else(|| anyhow::anyhow!("current user SID is unavailable"))?;
            let approval = wcleaner_core::Approval {
                operation_id: operation_id.clone(),
                plan_fingerprint: plan.fingerprint(),
                account_scope: plan.account_scope.clone(),
                granted_by_sid: user_sid,
                expires_epoch_seconds: now + approval_seconds,
            };
            let mut executor = connect_elevated_executor(&plan, &approval, now)?;
            let cancellation = cli_cancellation_token()?;
            if plan
                .targets
                .iter()
                .any(|t| matches!(t, wcleaner_core::CleanupTarget::ReviewedLeftover { .. }))
            {
                let report = executor
                    .run_reviewed_cleanup(
                        &mut store,
                        true,
                        || cancellation.load(std::sync::atomic::Ordering::Relaxed),
                        |_| {},
                    )
                    .map_err(anyhow::Error::msg)?;
                return print_operation_output(&report);
            }
            let vendor_batch = plan
                .targets
                .iter()
                .all(|target| matches!(target, wcleaner_core::CleanupTarget::InstallEntry { .. }));
            let report = if vendor_batch {
                wcleaner_engine::resume_vendor_uninstall_operation(
                    &mut store,
                    &operation_id,
                    &approval,
                    &mut executor,
                    &mut || cancellation.load(std::sync::atomic::Ordering::Relaxed),
                    now,
                )
                .map_err(engine_execution_error)?
            } else {
                wcleaner_engine::resume_interrupted_operation(
                    &mut store,
                    &operation_id,
                    &approval,
                    &mut executor,
                    &mut || cancellation.load(std::sync::atomic::Ordering::Relaxed),
                    now,
                )
                .map_err(engine_execution_error)?
            };
            print_operation_output(&report)?;
        }
        Command::Wipe {
            command:
                WipeCommand::FreeSpace {
                    drive,
                    passes,
                    confirm_irreversible,
                    max_fill_mb,
                    min_free_mb,
                    allow_removable,
                    scan_only,
                    progress,
                    database,
                },
        } => {
            if scan_only && confirm_irreversible {
                return Err(target_invalid(
                    "--scan-only cannot be combined with --confirm-irreversible",
                ));
            }
            if scan_only && progress {
                return Err(target_invalid(
                    "--scan-only cannot be combined with --progress because no mutation progress exists",
                ));
            }
            if !scan_only && !confirm_irreversible {
                return Err(approval_required(
                    "free-space wiping is irreversible for previously deleted data and requires --confirm-irreversible after reviewing the media limitations",
                ));
            }
            let info = wcleaner_windows::volume_space_info(&drive)
                .map_err(|error| target_invalid(format!("drive rejected: {error}")))?;
            let margin_bytes = min_free_mb.saturating_mul(1024 * 1024);
            let max_fill_bytes = max_fill_mb.map(|cap| cap.saturating_mul(1024 * 1024));
            let minimum_preflight_free_bytes = margin_bytes.saturating_mul(2);
            let mut blocking_reasons = Vec::new();
            match info.drive_type.as_str() {
                "fixed" => {}
                "removable" if allow_removable => {}
                "removable" => blocking_reasons
                    .push("removable media requires explicit --allow-removable review".to_string()),
                other => blocking_reasons.push(format!(
                    "media type {other} is unsupported for free-space wiping"
                )),
            }
            if margin_bytes == 0 {
                blocking_reasons.push(
                    "minimum free margin must be positive so the volume is never filled completely"
                        .to_string(),
                );
            }
            if info.free_bytes < minimum_preflight_free_bytes {
                blocking_reasons.push(format!(
                    "insufficient free space: {} bytes free but at least twice the {} byte margin is required",
                    info.free_bytes, margin_bytes
                ));
            }
            if scan_only {
                let device = serde_json::to_value(&info)?;
                let eligible = blocking_reasons.is_empty();
                print_operation_output(&serde_json::json!({
                    "scan_only": true,
                    "mutation_enabled": false,
                    "journal_operation_created": false,
                    "account_scope": "machine",
                    "irreversible_if_confirmed": true,
                    "recoverable_backup_created": false,
                    "physical_erasure_guaranteed": false,
                    "eligible": eligible,
                    "blocking_reasons": blocking_reasons,
                    "device": device,
                    "review": {
                        "drive": info.drive_root,
                        "passes": passes,
                        "max_fill_bytes": max_fill_bytes,
                        "min_free_bytes": margin_bytes,
                        "allow_removable": allow_removable,
                        "minimum_preflight_free_bytes": minimum_preflight_free_bytes,
                        "sufficient_free_space": info.free_bytes >= minimum_preflight_free_bytes,
                        "workspace": format!("{}\\WCleanerWipeTemp", info.drive_root),
                    },
                    "proposed_changes": [
                        "allocate and zero-fill one temporary WipeFill file per pass in the reviewed volume workspace",
                        "stop the tool's own allocation before it would consume the configured minimum free-space margin or optional test cap",
                        "flush and remove each temporary fill file before the pass is reported complete"
                    ],
                    "honest_limitations": wcleaner_windows::FREE_SPACE_WIPE_HONEST_LIMITATIONS,
                }))?;
                return Ok(());
            }
            match info.drive_type.as_str() {
                "fixed" => {}
                "removable" if allow_removable => {}
                other => {
                    return Err(blocked_by_state(format!(
                        "free-space wiping is supported only on fixed volumes (or removable media with --allow-removable); {drive} is {other}"
                    )));
                }
            }
            if margin_bytes == 0 {
                return Err(target_invalid(
                    "min free margin must be positive so the volume is never filled completely",
                ));
            }
            if info.free_bytes < minimum_preflight_free_bytes {
                return Err(blocked_by_state(format!(
                    "insufficient free space: {} bytes free but at least twice the {} byte margin is required",
                    info.free_bytes, margin_bytes
                )));
            }

            let target = wcleaner_core::CleanupTarget::FreeSpaceWipe {
                drive: drive.clone(),
                passes,
                max_fill_bytes,
                min_free_bytes: margin_bytes,
                allow_removable,
            };
            let targets = vec![target];
            let user_sid = wcleaner_windows::current_user_sid()
                .ok_or_else(|| anyhow::anyhow!("current user SID unavailable"))?;
            let now = std::time::SystemTime::now()
                .duration_since(std::time::UNIX_EPOCH)?
                .as_secs();
            let operation_nanos = std::time::SystemTime::now()
                .duration_since(std::time::UNIX_EPOCH)?
                .as_nanos();
            let module = wcleaner_core::Module::PermanentErasure;
            let account_scope = wcleaner_core::AccountScope::Machine;
            let plan = wcleaner_core::OperationPlan {
                id: format!(
                    "cli-free-space-wipe-{}",
                    wcleaner_core::stable_hex_digest(
                        format!(
                            "{module:?}|{now}|{operation_nanos}|{}|{user_sid}|{}",
                            std::process::id(),
                            serde_json::to_string(&targets)?
                        )
                        .as_bytes()
                    )
                ),
                module,
                account_scope: account_scope.clone(),
                scan_intensity: Some(wcleaner_core::ScanIntensity::Safe),
                targets,
                requested_by_sid: user_sid.clone(),
                created_epoch_seconds: now,
            };
            let approval = wcleaner_core::Approval {
                operation_id: plan.id.clone(),
                plan_fingerprint: plan.fingerprint(),
                account_scope,
                granted_by_sid: user_sid,
                expires_epoch_seconds: wcleaner_core::approval_expiration_epoch_seconds(
                    now,
                    plan.targets.len(),
                ),
            };
            let (cancel_path, progress_path) =
                wcleaner_windows::free_space_wipe_state_paths(&plan.id);
            if std::fs::symlink_metadata(&cancel_path).is_ok()
                || std::fs::symlink_metadata(&progress_path).is_ok()
            {
                return Err(blocked_by_state(
                    "free-space operation state path already exists; refusing ambiguous cancellation or progress state",
                ));
            }
            let cancellation = cli_cancellation_token()?;
            let finished = std::sync::Arc::new(std::sync::atomic::AtomicBool::new(false));
            let cancel_handle = {
                let finished = finished.clone();
                let cancellation = cancellation.clone();
                let cancel_path = cancel_path.clone();
                std::thread::spawn(move || {
                    while !finished.load(std::sync::atomic::Ordering::Acquire) {
                        if cancellation.load(std::sync::atomic::Ordering::Acquire) {
                            let _ = std::fs::write(&cancel_path, "cancelled\n");
                            return;
                        }
                        std::thread::sleep(std::time::Duration::from_millis(50));
                    }
                })
            };
            let progress_handle = progress.then(|| {
                let finished = finished.clone();
                let progress_path = progress_path.clone();
                std::thread::spawn(move || {
                    use std::io::{Read, Seek, SeekFrom};
                    let mut position = 0u64;
                    let mut pending = Vec::new();
                    let pump = |position: &mut u64, pending: &mut Vec<u8>| {
                        let Ok(mut file) = std::fs::File::open(&progress_path) else {
                            return;
                        };
                        if file
                            .metadata()
                            .map(|metadata| metadata.len() < *position)
                            .unwrap_or(false)
                        {
                            *position = 0;
                            pending.clear();
                        }
                        if file.seek(SeekFrom::Start(*position)).is_err() {
                            return;
                        }
                        let mut chunk = Vec::new();
                        if file.read_to_end(&mut chunk).is_err() {
                            return;
                        }
                        *position = (*position).saturating_add(chunk.len() as u64);
                        pending.extend_from_slice(&chunk);
                        print_complete_ndjson_lines(pending);
                    };
                    loop {
                        pump(&mut position, &mut pending);
                        if finished.load(std::sync::atomic::Ordering::Acquire) {
                            break;
                        }
                        std::thread::sleep(std::time::Duration::from_millis(100));
                    }
                    pump(&mut position, &mut pending);
                })
            });

            let execution_result = (|| -> anyhow::Result<wcleaner_engine::ExecutionReport> {
                let mut executor = connect_elevated_executor(&plan, &approval, now)?;
                let mut store = wcleaner_storage::Store::open(&database)?;
                Ok(wcleaner_engine::execute_plan(
                    &mut store,
                    &plan,
                    &approval,
                    &mut executor,
                    &mut || cancellation.load(std::sync::atomic::Ordering::Relaxed),
                    now,
                )?)
            })();
            finished.store(true, std::sync::atomic::Ordering::Release);
            let _ = cancel_handle.join();
            if let Some(handle) = progress_handle {
                let _ = handle.join();
            }
            let execution = execution_result?;
            let mut wipe_report = None;
            let mut wipe_failure = None;
            if let Ok(contents) = std::fs::read_to_string(&progress_path) {
                for event in contents
                    .lines()
                    .filter_map(|line| serde_json::from_str::<serde_json::Value>(line).ok())
                {
                    match event.get("type").and_then(serde_json::Value::as_str) {
                        Some("wipe_finished") => {
                            wipe_report = event.get("report").cloned();
                        }
                        Some("wipe_failed") => {
                            wipe_failure = Some(event);
                        }
                        _ => {}
                    }
                }
            }
            let output = serde_json::json!({
                "execution": execution,
                "wipe": wipe_report,
                "wipe_failure": wipe_failure,
                "journaled_worker_operation": true,
                "recoverable_backup_created": false,
                "physical_erasure_guaranteed": false,
                "honest_limitations": wcleaner_windows::FREE_SPACE_WIPE_HONEST_LIMITATIONS,
            });
            let _ = std::fs::remove_file(&cancel_path);
            let _ = std::fs::remove_file(&progress_path);
            if progress {
                emit_cli_stream_event(
                    true,
                    &serde_json::json!({
                        "type": "result",
                        "result": output,
                    }),
                );
                if execution.failed_items > 0 {
                    return Err(cli_exit_error(
                        EXIT_OPERATIONAL_FAILURE,
                        format!(
                            "operation completed with {} failed item(s)",
                            execution.failed_items
                        ),
                    ));
                }
            } else {
                print_operation_output(&output)?;
            }
            if execution.cancelled {
                return Err(operation_cancelled(
                    "free-space wipe cancelled; temporary fill space was recovered",
                ));
            }
        }
        Command::SecureDelete {
            path,
            passes,
            confirm_irreversible,
            allow_user_data,
            scan_only,
            approval_fingerprint,
            database,
        } => {
            if scan_only && confirm_irreversible {
                return Err(target_invalid(
                    "--scan-only cannot be combined with --confirm-irreversible",
                ));
            }
            if !scan_only && !confirm_irreversible {
                return Err(approval_required(
                    "secure deletion is irreversible and requires --confirm-irreversible",
                ));
            }
            if !(1..=7).contains(&passes) {
                return Err(target_invalid(
                    "secure deletion pass count must be between 1 and 7",
                ));
            }
            let Some(path_string) = path.as_os_str().to_str().map(str::to_owned) else {
                return Err(target_invalid(
                    "secure deletion target path is ambiguous because it is not valid Unicode",
                ));
            };
            let device = match wcleaner_windows::validate_secure_erasure_target(
                &path_string,
                allow_user_data,
            ) {
                Ok(device) => device,
                Err(wcleaner_windows::SecureErasureTargetError::UserDataApprovalRequired) => {
                    return Err(approval_required(
                        "secure deletion inside user data also requires --allow-user-data",
                    ));
                }
                Err(error) => return Err(target_invalid(error.to_string())),
            };
            if wcleaner_windows::secure_erasure_target_is_absent(&path)
                .map_err(|error| target_invalid(error.to_string()))?
            {
                println!(
                    "{}",
                    serde_json::to_string_pretty(&serde_json::json!({
                        "status": "already_absent",
                        "path": path,
                        "device": &device,
                        "irreversible": true,
                    }))?
                );
                return Ok(());
            }
            let preview =
                wcleaner_backup::inspect_secure_erasure_target(&path, passes, allow_user_data)
                    .map_err(|error| target_invalid(error.to_string()))?;
            if scan_only {
                println!(
                    "{}",
                    serde_json::to_string_pretty(&serde_json::json!({
                        "preview": preview,
                        "device": device,
                        "scan_only": true,
                        "mutation_enabled": false,
                        "irreversible_if_confirmed": true,
                        "physical_erasure_guaranteed": false,
                        "media_note": "overwriting is not a physical erasure guarantee on SSD, flash, copy-on-write, or wear-leveled media"
                    }))?
                );
                return Ok(());
            }
            let Some(approval_fingerprint) = approval_fingerprint else {
                return Err(approval_required(
                    "secure deletion requires --approval-fingerprint from the matching --scan-only review",
                ));
            };
            if approval_fingerprint != preview.fingerprint {
                return Err(approval_required(
                    "secure deletion target changed since review; rerun --scan-only and pass the new approval fingerprint",
                ));
            }
            let user_profile = std::env::var("USERPROFILE")
                .map(|value| wcleaner_core::normalize_path(&value))
                .unwrap_or_default();
            let normalized_path = wcleaner_core::normalize_path(&path_string);
            let account_scope = if !user_profile.is_empty()
                && (normalized_path == user_profile
                    || normalized_path.starts_with(&format!("{user_profile}\\")))
            {
                wcleaner_core::AccountScope::CurrentUser
            } else {
                wcleaner_core::AccountScope::Machine
            };
            let target = wcleaner_core::CleanupTarget::SecureErasure {
                path: path_string,
                passes,
                allow_user_data,
                expected_fingerprint: preview.fingerprint,
            };
            let report = execute_privileged_file_targets(
                wcleaner_core::Module::PermanentErasure,
                vec![target],
                &database,
                "cli-secure-delete",
                account_scope,
            )?;
            print_operation_output(&serde_json::json!({
                "execution": report,
                "irreversible": true,
                "recoverable_backup_created": false,
                "physical_erasure_guaranteed": false,
                "media_note": "overwriting is not a physical erasure guarantee on SSD, flash, copy-on-write, or wear-leveled media"
            }))?;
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

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn broad_capture_file_scope_filter_accepts_only_portable_roots() {
        let mappings = vec![wcleaner_tracing::PathScopeMapping {
            placeholder: "<PROGRAMFILES>".into(),
            root: r"C:\Program Files".into(),
            scope: wcleaner_tracing::TracePathScope::ProgramFiles,
        }];
        assert!(capture_file_path_is_portable(
            r"c:\program files\Fixture\app.exe",
            &mappings
        ));
        assert!(capture_file_path_is_portable(
            r"C:\Program Files",
            &mappings
        ));
        assert!(!capture_file_path_is_portable(
            r"C:\Outside\app.exe",
            &mappings
        ));
        assert!(!capture_file_path_is_portable(
            r"C:\Program Files\..\Outside\app.exe",
            &mappings
        ));
    }

    #[test]
    fn broad_capture_registry_filter_rejects_machine_specific_sids() {
        let current = "S-1-5-21-100-200-300-1001";
        assert!(capture_registry_identity_is_portable(
            r"hklm\software\fixture",
            None
        ));
        assert!(capture_registry_identity_is_portable(
            r"hkusers\s-1-5-21-100-200-300-1001\software\fixture",
            Some(current)
        ));
        assert!(capture_registry_identity_is_portable(
            r"hkusers\WCHiveProbe\software\fixture",
            Some(current)
        ));
        assert!(!capture_registry_identity_is_portable(
            r"hkusers\s-1-5-21-999-999-999-1002\software\fixture",
            Some(current)
        ));
        assert!(!capture_registry_identity_is_portable(
            r"hkusers\s-1-5-80-123\software\fixture",
            Some(current)
        ));
        assert!(!capture_registry_identity_is_portable(
            r"hkusers",
            Some(current)
        ));
    }

    #[test]
    fn custom_search_locations_are_deduplicated_and_scanned_for_exact_names() {
        let temp = tempfile::tempdir().unwrap();
        let custom = temp.path().join("custom");
        std::fs::create_dir(&custom).unwrap();
        let exact = custom.join("Alpha");
        std::fs::create_dir(&exact).unwrap();
        let entry = wcleaner_core::InstallEntry {
            stable_id: "fixture".into(),
            display_name: "Alpha".into(),
            version: None,
            publisher: None,
            install_location: None,
            uninstall_command: None,
            quiet_uninstall_command: None,
            registry_key: None,
            product_id: None,
            owner_sid: None,
            registry_view: None,
            account_scope: wcleaner_core::AccountScope::CurrentUser,
            kind: wcleaner_core::InstallKind::Exe,
            size_bytes: None,
            system_component: false,
            hidden: false,
        };
        let (roots, _, locations, _) =
            file_scan_roots_with_custom_locations(&entry, false, &[custom.clone(), custom.clone()]);
        assert_eq!(
            locations
                .iter()
                .filter(|location| *location == &custom)
                .count(),
            1
        );
        assert!(roots.iter().any(|root| root.path == exact));
    }

    #[test]
    fn operation_output_failure_and_cancellation_are_classified() {
        let cancelled = serde_json::json!({"vendor":{"cancelled":true,"failed_items":0}});
        let error = print_operation_output(&cancelled).unwrap_err();
        let exit = error.downcast_ref::<CliExitError>().unwrap();
        assert_eq!(exit.code, EXIT_CANCELLED);

        let failed = serde_json::json!({"outer":[{"failed_items":2}]});
        let error = print_operation_output(&failed).unwrap_err();
        let exit = error.downcast_ref::<CliExitError>().unwrap();
        assert_eq!(exit.code, EXIT_OPERATIONAL_FAILURE);
    }

    #[test]
    fn forced_scan_path_rejects_broad_roots_and_accepts_specific_remnants() {
        for path in [
            std::path::Path::new(r"C:\"),
            std::path::Path::new(r"C:\Program Files"),
            std::path::Path::new(r"C:\ProgramData"),
            std::path::Path::new(r"C:\Windows"),
        ] {
            assert!(
                validate_forced_scan_path(path).is_err(),
                "{}",
                path.display()
            );
        }
        let temp = tempfile::tempdir().unwrap();
        let specific = temp.path().join("FixtureApp");
        std::fs::create_dir(&specific).unwrap();
        validate_forced_scan_path(&specific).unwrap();
    }

    #[test]
    fn store_app_reset_resolution_does_not_apply_removal_dependency_blocking() {
        let dependency = wcleaner_windows::StoreAppEntry {
            name: "Dependency".into(),
            display_name: String::new(),
            package_full_name: "Dependency_1_x64__abc".into(),
            publisher: String::new(),
            version: String::new(),
            install_location: None,
            framework: false,
            resource_package: false,
            non_removable: false,
            system_app: false,
            signature_kind: 0,
            dependencies: vec![],
            package_family_name: "FixtureFamily_abc".into(),
            architecture: "x64".into(),
            publisher_id: "abc".into(),
            resource_id: String::new(),
            bundle: false,
            optional: false,
            development_mode: false,
            status_ok: Some(true),
            status_details: Vec::new(),
            non_removable_known: true,
        };
        let mut dependent = dependency.clone();
        dependent.name = "Dependent".into();
        dependent.package_full_name = "Dependent_1_x64__abc".into();
        dependent.dependencies = vec![dependency.package_full_name.clone()];
        let entries = vec![dependency.clone(), dependent];
        assert!(
            resolve_removable_store_apps(
                &entries,
                std::slice::from_ref(&dependency.package_full_name)
            )
            .is_err()
        );
        assert!(
            resolve_resettable_store_apps(
                &entries,
                std::slice::from_ref(&dependency.package_full_name)
            )
            .is_ok()
        );
    }

    #[test]
    fn store_app_batch_resolution_rejects_duplicates() {
        let entry = wcleaner_windows::StoreAppEntry {
            name: "Fixture".into(),
            display_name: String::new(),
            package_full_name: "Fixture_1.0_x64__abc".into(),
            publisher: String::new(),
            version: String::new(),
            install_location: None,
            framework: false,
            resource_package: false,
            non_removable: false,
            system_app: false,
            signature_kind: 0,
            dependencies: vec![],
            package_family_name: "FixtureFamily_abc".into(),
            architecture: "x64".into(),
            publisher_id: "abc".into(),
            resource_id: String::new(),
            bundle: false,
            optional: false,
            development_mode: false,
            status_ok: Some(true),
            status_details: Vec::new(),
            non_removable_known: true,
        };
        let error = resolve_removable_store_apps(
            std::slice::from_ref(&entry),
            &[
                entry.package_full_name.clone(),
                entry.package_full_name.clone(),
            ],
        )
        .unwrap_err();
        assert_eq!(
            error.downcast_ref::<CliExitError>().unwrap().code,
            EXIT_TARGET_INVALID
        );
    }

    #[test]
    fn vendor_batch_resolution_rejects_duplicates_before_invocation() {
        let entry = wcleaner_core::InstallEntry {
            stable_id: "fixture".into(),
            display_name: "Fixture".into(),
            version: None,
            publisher: None,
            install_location: None,
            uninstall_command: Some("fixture-uninstall.exe".into()),
            quiet_uninstall_command: None,
            registry_key: None,
            product_id: None,
            owner_sid: None,
            registry_view: None,
            account_scope: wcleaner_core::AccountScope::Machine,
            kind: wcleaner_core::InstallKind::Exe,
            size_bytes: None,
            system_component: false,
            hidden: false,
        };
        let error = resolve_vendor_batch_entries(
            &[entry],
            &["fixture".to_string(), "fixture".to_string()],
            false,
            false,
        )
        .unwrap_err();
        assert_eq!(
            error.downcast_ref::<CliExitError>().unwrap().code,
            EXIT_TARGET_INVALID
        );
    }

    #[test]
    fn exact_install_matching_can_require_registry_bitness() {
        let entry =
            |stable_id: &str, view: wcleaner_core::RegistryView| wcleaner_core::InstallEntry {
                stable_id: stable_id.into(),
                display_name: "Fixture App".into(),
                version: None,
                publisher: None,
                install_location: None,
                uninstall_command: None,
                quiet_uninstall_command: None,
                registry_key: None,
                product_id: None,
                owner_sid: None,
                registry_view: Some(view),
                account_scope: wcleaner_core::AccountScope::Machine,
                kind: wcleaner_core::InstallKind::Exe,
                size_bytes: None,
                system_component: false,
                hidden: false,
            };
        let entries = vec![
            entry("x64", wcleaner_core::RegistryView::X64),
            entry("x86", wcleaner_core::RegistryView::X86),
        ];
        assert_eq!(
            exact_install_matches(&entries, "fixture app", None).len(),
            2
        );
        let x86 = exact_install_matches(
            &entries,
            "fixture app",
            Some(wcleaner_core::RegistryView::X86),
        );
        assert_eq!(x86.len(), 1);
        assert_eq!(x86[0].stable_id, "x86");
    }

    #[test]
    fn hunter_resolution_rejects_ambiguous_or_changed_targets() {
        let install = |stable_id: &str| wcleaner_windows::HunterInstallMatch {
            stable_id: stable_id.into(),
            display_name: stable_id.into(),
            install_location: r"C:\Fixture".into(),
        };
        let mut window = wcleaner_windows::HunterWindowIdentity {
            hwnd: 1,
            title: "Fixture".into(),
            process_id: 42,
            process_path: Some(r"C:\Fixture\fixture.exe".into()),
            creation_filetime: Some(133_000_000_000_000_000),
            install_matches: vec![install("one"), install("two")],
            ambiguous: true,
            target_kind: wcleaner_windows::HunterTargetKind::Window,
        };
        assert!(
            wcleaner_engine::hunter::resolve_hunter_stable_id(
                std::slice::from_ref(&window),
                42,
                None
            )
            .is_err()
        );
        assert!(
            wcleaner_engine::hunter::resolve_hunter_stable_id(
                std::slice::from_ref(&window),
                42,
                Some("one")
            )
            .is_ok()
        );
        assert!(
            wcleaner_engine::hunter::resolve_hunter_stable_id(
                std::slice::from_ref(&window),
                42,
                Some("other")
            )
            .is_err()
        );
        window.install_matches = vec![install("one")];
        window.ambiguous = false;
        let (stable_id, windows) = wcleaner_engine::hunter::resolve_hunter_stable_id(
            std::slice::from_ref(&window),
            42,
            None,
        )
        .unwrap();
        assert_eq!(stable_id, "one");
        assert_eq!(windows.len(), 1);
        assert!(
            wcleaner_engine::hunter::resolve_hunter_stable_id(
                std::slice::from_ref(&window),
                43,
                None
            )
            .is_err()
        );
    }

    #[test]
    fn cancelled_elevation_maps_to_stable_cancelled_exit() {
        let error = elevated_connect_failure(wcleaner_windows::ElevatedIpcError::Launch(
            wcleaner_windows::ElevatedLaunchError::Cancelled,
        ));
        let cli_error = error.downcast_ref::<CliExitError>().unwrap();
        assert_eq!(cli_error.code, EXIT_CANCELLED);
        assert_eq!(cli_error_class(cli_error.code), "cancelled");
        assert!(cli_error.message.contains("no operation started"));
    }

    #[test]
    fn missing_or_timed_out_elevation_maps_to_blocked_state_exit() {
        let missing = elevated_connect_failure(wcleaner_windows::ElevatedIpcError::Launch(
            wcleaner_windows::ElevatedLaunchError::WorkerMissing(PathBuf::from(
                r"C:\Fixture\missing-worker.exe",
            )),
        ));
        assert_eq!(
            missing.downcast_ref::<CliExitError>().unwrap().code,
            EXIT_BLOCKED_BY_STATE
        );

        let timeout = elevated_connect_failure(wcleaner_windows::ElevatedIpcError::Timeout);
        assert_eq!(
            timeout.downcast_ref::<CliExitError>().unwrap().code,
            EXIT_BLOCKED_BY_STATE
        );
    }

    #[test]
    fn cleanup_target_selection_is_exact_and_fail_closed() {
        let file = wcleaner_core::CleanupTarget::File {
            path: "/Fixture/One.tmp".into(),
        };
        let registry = wcleaner_core::CleanupTarget::RegistryValue {
            key_path: "HKLM/Software/Fixture".into(),
            value_name: "FixtureValue".into(),
            view: wcleaner_core::RegistryView::X64,
        };
        let targets = vec![file.clone(), registry];
        assert_eq!(cleanup_target_identity(&file), r"file:\fixture\one.tmp");
        let selected =
            select_automatic_cleanup_targets(&targets, &[r"FILE:\FIXTURE\ONE.TMP".into()]).unwrap();
        assert_eq!(selected, vec![file]);
        let error =
            select_automatic_cleanup_targets(&targets, &["file:/missing".into()]).unwrap_err();
        assert_eq!(
            error.downcast_ref::<CliExitError>().unwrap().code,
            EXIT_TARGET_INVALID
        );
    }

    #[test]
    fn junk_approval_fingerprint_is_sha256_order_independent_and_exact() {
        let first = wcleaner_core::CleanupTarget::File {
            path: "one.tmp".into(),
        };
        let second = wcleaner_core::CleanupTarget::File {
            path: "two.tmp".into(),
        };
        let fingerprint = cleanup_target_set_fingerprint(&[first.clone(), second.clone()]);
        assert_eq!(fingerprint.len(), 64);
        assert_eq!(
            fingerprint,
            cleanup_target_set_fingerprint(&[second.clone(), first.clone()])
        );
        assert_ne!(
            fingerprint,
            cleanup_target_set_fingerprint(&[
                first,
                second,
                wcleaner_core::CleanupTarget::File {
                    path: "three.tmp".into(),
                }
            ])
        );
    }

    #[test]
    fn text_export_escapes_control_characters_and_backslashes() {
        let bs = '\\';
        let input = format!("a\nb{}c\td", bs);
        let expected = format!("a{}nb{}{}c{}td", bs, bs, bs, bs);
        assert_eq!(escape_text(&input), expected);
    }
    #[test]
    fn cleanup_targets_clear_directory_contents_without_targeting_container() {
        let temp = tempfile::tempdir().unwrap();
        std::fs::write(temp.path().join("file.tmp"), "fixture").unwrap();
        std::fs::create_dir(temp.path().join("child-cache")).unwrap();
        let targets = cleanup_targets_for_path(temp.path()).unwrap();
        assert_eq!(targets.len(), 2);
        assert!(targets.iter().all(|target| match target {
            wcleaner_core::CleanupTarget::File { path }
            | wcleaner_core::CleanupTarget::Directory { path } => {
                path != &temp.path().display().to_string()
            }
            _ => false,
        }));
    }

    #[test]
    fn history_export_links_backup_ids_and_reclaimed_bytes() {
        struct AllowSpace;
        impl wcleaner_backup::DiskSpaceProbe for AllowSpace {
            fn ensure_free_space(
                &self,
                _vault: &std::path::Path,
                _required: u64,
            ) -> Result<(), String> {
                Ok(())
            }
        }
        let temp = tempfile::tempdir().unwrap();
        let source = temp.path().join("reclaimed.txt");
        std::fs::write(&source, "12345").unwrap();
        let vault = temp.path().join("vault");
        let target = wcleaner_core::CleanupTarget::File {
            path: source.display().to_string(),
        };
        let manifest = wcleaner_backup::quarantine_path(
            &source,
            &vault,
            "op-linked",
            &target,
            10,
            &AllowSpace,
        )
        .unwrap();
        let mut export = vec![HistoryExportOperation {
            operation_id: "op-linked".into(),
            module: "JunkFiles".into(),
            account_scope: "CurrentUser".into(),
            state: "completed".into(),
            created_epoch_seconds: 1,
            updated_epoch_seconds: 2,
            file_backup_ids: Vec::new(),
            registry_backup_ids: Vec::new(),
            reclaimed_bytes: 0,
            total_items: 0,
            failed_items: 0,
            unfinished_items: 0,
            item_state_counts: std::collections::BTreeMap::new(),
            items: Vec::new(),
            items_truncated: false,
            journal_evidence: Vec::new(),
        }];
        attach_backup_links(&mut export, &vault).unwrap();
        assert_eq!(export[0].file_backup_ids, vec![manifest.backup_id]);
        assert_eq!(export[0].reclaimed_bytes, 5);
    }

    #[test]
    fn vendor_item_outcomes_distinguish_reboot_failure_and_cancellation() {
        let target_json =
            r#"{"InstallEntry":{"stable_id":"fixture","expected_identity_sha256":"hash"}}"#;
        let record =
            |state: &str, payload: serde_json::Value| wcleaner_storage::OperationItemRecord {
                item_key: format!("{state}-item"),
                state: state.into(),
                target_json: target_json.into(),
                payload_json: payload.to_string(),
                updated_epoch_seconds: 1,
            };
        let reboot = vendor_item_outcome(&record(
            "completed",
            serde_json::json!({"result":{"vendor_uninstallers":[{"outcome":"reboot_required","exit_code":3010}]}}),
        ));
        assert_eq!(
            reboot.get("outcome").and_then(serde_json::Value::as_str),
            Some("reboot_required")
        );
        assert_eq!(
            reboot.get("exit_code").and_then(serde_json::Value::as_i64),
            Some(3010)
        );
        let cancelled = vendor_item_outcome(&record(
            "failed",
            serde_json::json!({"error":"vendor uninstall failed: vendor uninstaller failed with exit code 1602 after 0 completed item(s)"}),
        ));
        assert_eq!(
            cancelled.get("outcome").and_then(serde_json::Value::as_str),
            Some("cancelled")
        );
        let failed = vendor_item_outcome(&record(
            "failed",
            serde_json::json!({"error":"vendor uninstall failed: vendor uninstaller failed with exit code 1605 after 0 completed item(s)"}),
        ));
        assert_eq!(
            failed.get("outcome").and_then(serde_json::Value::as_str),
            Some("failed")
        );
        let skipped = vendor_item_outcome(&record(
            "skipped",
            serde_json::json!({"reason":"user-cancelled vendor uninstall is not retried"}),
        ));
        assert_eq!(
            skipped.get("outcome").and_then(serde_json::Value::as_str),
            Some("cancelled")
        );
    }

    #[test]
    fn cancellation_tokens_can_be_created_repeatedly_in_one_process() {
        let first = cli_cancellation_token().unwrap();
        let second = cli_cancellation_token().unwrap();
        assert!(!first.load(std::sync::atomic::Ordering::Relaxed));
        assert!(!second.load(std::sync::atomic::Ordering::Relaxed));
    }

    #[test]
    fn same_profile_extension_batch_execution_uses_one_atomic_batch_target() {
        let temp = tempfile::tempdir().unwrap();
        let profile_root = temp.path().join("profile-one");
        std::fs::create_dir_all(&profile_root).unwrap();
        std::fs::write(
            profile_root.join("extensions.json"),
            serde_json::json!({
                "addons": [
                    {"id":"one@example.invalid","type":"extension","location":"app-profile"},
                    {"id":"control@example.invalid","type":"extension","location":"app-profile"},
                    {"id":"two@example.invalid","type":"extension","location":"app-profile"}
                ]
            })
            .to_string(),
        )
        .unwrap();
        let extension = |id: &str| wcleaner_browser::BrowserExtension {
            stable_id: format!("firefox|profile-one|{id}"),
            browser: wcleaner_browser::BrowserKind::Firefox,
            profile_id: "profile-one".into(),
            profile_name: Some("profile-one".into()),
            extension_id: id.into(),
            name: Some(id.into()),
            version: None,
            enabled: true,
            managed_or_policy: false,
            install_location: Some("app-profile".into()),
            path: None,
        };
        let roots = vec![wcleaner_browser::BrowserProfileRoot {
            browser: wcleaner_browser::BrowserKind::Firefox,
            profile_id: "profile-one".into(),
            profile_name: Some("profile-one".into()),
            root: profile_root.clone(),
            cache_root: None,
        }];
        let extensions = vec![
            extension("one@example.invalid"),
            extension("two@example.invalid"),
        ];

        let targets = firefox_extension_cleanup_targets(&extensions, &roots).unwrap();
        assert_eq!(targets.len(), 1);
        match &targets[0] {
            wcleaner_core::CleanupTarget::FirefoxExtensionBatchRemoval {
                extension_ids,
                expected_extensions_json_sha256,
                ..
            } => {
                assert_eq!(
                    extension_ids,
                    &vec![
                        "one@example.invalid".to_string(),
                        "two@example.invalid".to_string()
                    ]
                );
                assert_eq!(expected_extensions_json_sha256.len(), 64);
            }
            other => panic!("same-profile batch did not use atomic batch target: {other:?}"),
        }

        let single = firefox_extension_cleanup_targets(&extensions[..1], &roots).unwrap();
        assert!(matches!(
            single.as_slice(),
            [wcleaner_core::CleanupTarget::FirefoxExtensionRemoval { .. }]
        ));
    }

    #[test]
    fn completed_operation_detail_extracts_exact_worker_result() {
        let temp = tempfile::tempdir().unwrap();
        let database = temp.path().join("history.db");
        let target = wcleaner_core::CleanupTarget::FirefoxExtensionRemoval {
            browser: "firefox".into(),
            profile_id: "profile-one".into(),
            profile_root: r"C:\Users\Fixture\Firefox\Profiles\profile-one".into(),
            extension_id: "remove@example.com".into(),
            expected_extensions_json_sha256: "a".repeat(64),
        };
        let plan = wcleaner_core::OperationPlan {
            id: "op-firefox-extension".into(),
            module: wcleaner_core::Module::BrowserExtensions,
            account_scope: wcleaner_core::AccountScope::CurrentUser,
            scan_intensity: None,
            targets: vec![target.clone()],
            requested_by_sid: "S-1-5-18".into(),
            created_epoch_seconds: 1,
        };
        let mut store = wcleaner_storage::Store::open(&database).unwrap();
        store
            .record_operation(&plan, wcleaner_storage::OperationState::Running, 1)
            .unwrap();
        store
            .record_item_checkpoint(
                &plan.id,
                &target,
                wcleaner_storage::OperationItemState::Completed,
                &serde_json::json!({
                    "result": {
                        "firefox_extension_removal": {
                            "completion": "uncertain",
                            "completion_uncertainties": ["injected uncertainty"]
                        }
                    }
                }),
                2,
            )
            .unwrap();
        drop(store);

        let detail = completed_operation_detail(&database, &plan.id, "firefox_extension_removal")
            .unwrap()
            .unwrap();
        assert_eq!(
            detail.get("completion").and_then(serde_json::Value::as_str),
            Some("uncertain")
        );
        assert!(
            completed_operation_detail(&database, &plan.id, "missing_detail")
                .unwrap()
                .is_none()
        );
    }

    #[test]
    fn failed_install_stable_ids_extracts_only_failed_install_entries() {
        let temp = tempfile::tempdir().unwrap();
        let mut store = wcleaner_storage::Store::open(temp.path().join("history.db")).unwrap();
        let target = wcleaner_core::CleanupTarget::InstallEntry {
            stable_id: "failed-app".into(),
            expected_identity_sha256: "hash".into(),
            approved_unsigned_sha256: None,
        };
        let other = wcleaner_core::CleanupTarget::File {
            path: r"C:\Fixture\file.tmp".into(),
        };
        let cancelled = wcleaner_core::CleanupTarget::InstallEntry {
            stable_id: "cancelled-app".into(),
            expected_identity_sha256: "hash".into(),
            approved_unsigned_sha256: None,
        };
        let plan = wcleaner_core::OperationPlan {
            id: "op-fallback".into(),
            module: wcleaner_core::Module::DesktopUninstall,
            account_scope: wcleaner_core::AccountScope::Machine,
            scan_intensity: None,
            targets: vec![target.clone(), other.clone(), cancelled.clone()],
            requested_by_sid: "S-1-5-18".into(),
            created_epoch_seconds: 1,
        };
        store
            .record_operation(&plan, wcleaner_storage::OperationState::Running, 1)
            .unwrap();
        store
            .record_item_checkpoint(
                &plan.id,
                &target,
                wcleaner_storage::OperationItemState::Failed,
                &serde_json::json!({"error":"quiet failure"}),
                2,
            )
            .unwrap();
        store
            .record_item_checkpoint(
                &plan.id,
                &other,
                wcleaner_storage::OperationItemState::Failed,
                &serde_json::json!({"error":"unrelated"}),
                3,
            )
            .unwrap();
        store
            .record_item_checkpoint(
                &plan.id,
                &cancelled,
                wcleaner_storage::OperationItemState::Failed,
                &serde_json::json!({"error":"vendor uninstall failed: vendor uninstaller failed with exit code 1602 after 0 completed item(s)"}),
                4,
            )
            .unwrap();
        assert_eq!(
            failed_install_stable_ids(&store, &plan.id).unwrap(),
            vec!["failed-app"],
            "exit 1602/1223 user cancellations must be excluded from interactive fallback retries"
        );
    }

    #[test]
    fn history_table_export_uses_spreadsheet_and_html_escaping() {
        let operations = vec![HistoryExportOperation {
            operation_id: "=cmd-op".into(),
            module: "JunkFiles<script>".into(),
            account_scope: "CurrentUser".into(),
            state: "completed".into(),
            created_epoch_seconds: 1,
            updated_epoch_seconds: 2,
            total_items: 1,
            failed_items: 0,
            unfinished_items: 0,
            reclaimed_bytes: 5,
            file_backup_ids: vec!["backup-1".into()],
            registry_backup_ids: vec![],
            item_state_counts: std::collections::BTreeMap::new(),
            items: vec![],
            items_truncated: false,
            journal_evidence: Vec::new(),
        }];
        let xls = history_table_export(&operations, false);
        assert!(xls.contains("&#39;=cmd-op"));
        let html = history_table_export(&operations, true);
        assert!(html.contains("JunkFiles&lt;script&gt;"));
        assert!(!html.contains("<script>"));
    }

    #[test]
    fn active_recovery_backup_ids_include_unfinished_operation_payloads() {
        let temp = tempfile::tempdir().unwrap();
        let database = temp.path().join("history.db");
        let mut store = wcleaner_storage::Store::open(&database).unwrap();
        let target = wcleaner_core::CleanupTarget::File {
            path: r"C:\Fixture\file.tmp".into(),
        };
        let plan = wcleaner_core::OperationPlan {
            id: "op-active-backup".into(),
            module: wcleaner_core::Module::JunkFiles,
            account_scope: wcleaner_core::AccountScope::CurrentUser,
            scan_intensity: None,
            targets: vec![target.clone()],
            requested_by_sid: "S-1-5-18".into(),
            created_epoch_seconds: 1,
        };
        store
            .record_operation(&plan, wcleaner_storage::OperationState::Running, 1)
            .unwrap();
        store
            .record_item_checkpoint(
                &plan.id,
                &target,
                wcleaner_storage::OperationItemState::Completed,
                &serde_json::json!({"result":{"file_backup_id":"file-backup-active"}}),
                2,
            )
            .unwrap();
        let active = active_recovery_backup_ids(&database).unwrap();
        assert!(active.contains("file-backup-active"));
        store
            .update_operation_state(
                &plan.id,
                wcleaner_storage::OperationState::Completed,
                &serde_json::json!({}),
                3,
            )
            .unwrap();
        assert!(
            !active_recovery_backup_ids(&database)
                .unwrap()
                .contains("file-backup-active")
        );
    }

    #[test]
    fn history_export_omits_target_details_by_default() {
        let history = vec![wcleaner_storage::OperationHistoryRecord {
            operation_id: "op".into(),
            module: "DesktopUninstall".into(),
            account_scope: "CurrentUser".into(),
            state: "failed".into(),
            created_epoch_seconds: 1,
            updated_epoch_seconds: 2,
            items: vec![
                wcleaner_storage::OperationItemRecord {
                    item_key: "item".into(),
                    state: "failed".into(),
                    target_json: r#"{"File":{"path":"C:\\secret"}}"#.into(),
                    payload_json: "{}".into(),
                    updated_epoch_seconds: 2,
                },
                wcleaner_storage::OperationItemRecord {
                    item_key: "pending-item".into(),
                    state: "pending".into(),
                    target_json: r#"{"File":{"path":"C:\\pending"}}"#.into(),
                    payload_json: "{}".into(),
                    updated_epoch_seconds: 2,
                },
            ],
        }];
        let export = export_history(&history, false);
        assert!(export[0].items[0].target.is_none());
        assert!(export[0].items[1].target.is_none());
        assert_eq!(export[0].total_items, 2);
        assert_eq!(export[0].failed_items, 1);
        assert_eq!(export[0].unfinished_items, 1);
        assert_eq!(export[0].item_state_counts.get("failed"), Some(&1));
        assert_eq!(export[0].item_state_counts.get("pending"), Some(&1));
        let export = export_history(&history, true);
        assert!(export[0].items[0].target.is_some());
    }

    #[test]
    fn update_journal_authentication_accepts_genuine_and_rejects_tampering() {
        let key = [7u8; 32];
        let payload = r#"{"version":"99.0.0","state":"apply_started"}"#;
        let envelope = update_journal_envelope_with_key(payload, &key);
        assert_eq!(
            read_update_journal_payload(&envelope, &key).unwrap(),
            payload
        );
        assert!(
            read_update_journal_payload(payload, &key)
                .unwrap_err()
                .contains("not authenticated")
        );
        let tampered = envelope.replace("99.0.0", "98.0.0");
        assert!(
            read_update_journal_payload(&tampered, &key)
                .unwrap_err()
                .contains("forged or tampered")
        );
        let wrong_key = [8u8; 32];
        assert!(
            read_update_journal_payload(&envelope, &wrong_key)
                .unwrap_err()
                .contains("forged or tampered")
        );
    }

    #[test]
    fn journal_key_fingerprint_is_sha256_of_exact_key() {
        use sha2::Digest;
        let key = [7u8; 32];
        assert_eq!(
            update_journal_key_fingerprint(&key),
            hex_encode(&sha2::Sha256::digest(key))
        );
        assert_ne!(
            update_journal_key_fingerprint(&key),
            update_journal_key_fingerprint(&[8u8; 32])
        );
    }

    #[test]
    fn journal_key_reset_does_not_write_through_a_hardlink_preplant() {
        let temp = tempfile::tempdir().unwrap();
        let attacker_copy = temp.path().join("attacker-copy.key");
        let original = "0".repeat(64);
        std::fs::write(&attacker_copy, &original).unwrap();
        let key_path = temp.path().join("update-journal.key");
        std::fs::hard_link(&attacker_copy, &key_path).unwrap();

        let key = create_journal_key_with_provenance_reset_at(&key_path).unwrap();
        assert_eq!(key.len(), 32);
        assert_eq!(
            std::fs::read_to_string(&key_path).unwrap(),
            hex_encode(&key)
        );
        assert_eq!(
            std::fs::read_to_string(&attacker_copy).unwrap(),
            original,
            "fresh key material must not leak through the preplanted hardlink"
        );
    }

    #[test]
    fn rollback_cleanup_accepts_exact_snapshot_and_refuses_wider_paths() {
        let temp = tempfile::tempdir().unwrap();
        let rollback_base = temp.path().join("WCleaner").join("UpdateRollback");
        let exact = rollback_base.join("v1.0.0");
        std::fs::create_dir_all(&exact).unwrap();
        std::fs::write(exact.join("sentinel.txt"), "snapshot").unwrap();
        let journal = serde_json::json!({
            "previous_version": "1.0.0",
            "rollback_snapshot": exact.display().to_string(),
        });
        assert!(cleanup_completed_rollback_snapshot(&journal, temp.path()));
        assert!(!exact.exists());

        std::fs::create_dir_all(&rollback_base).unwrap();
        let base_journal = serde_json::json!({
            "previous_version": "1.0.0",
            "rollback_snapshot": rollback_base.display().to_string(),
        });
        assert!(!cleanup_completed_rollback_snapshot(
            &base_journal,
            temp.path()
        ));
        assert!(rollback_base.is_dir());

        let sibling = rollback_base.join("v9.9.9");
        std::fs::create_dir_all(&sibling).unwrap();
        let sibling_journal = serde_json::json!({
            "previous_version": "1.0.0",
            "rollback_snapshot": sibling.display().to_string(),
        });
        assert!(!cleanup_completed_rollback_snapshot(
            &sibling_journal,
            temp.path()
        ));
        assert!(sibling.is_dir());

        let victim = temp.path().join("Victim");
        std::fs::create_dir_all(&victim).unwrap();
        let traversal = temp.path().join("WCleaner").join("..").join("Victim");
        let traversal_journal = serde_json::json!({
            "previous_version": "1.0.0",
            "rollback_snapshot": traversal.display().to_string(),
        });
        assert!(!cleanup_completed_rollback_snapshot(
            &traversal_journal,
            temp.path()
        ));
        assert!(victim.is_dir());
    }

    #[test]
    fn rollback_cleanup_refuses_reparse_snapshot_root_instead_of_deleting_target() {
        let temp = tempfile::tempdir().unwrap();
        let rollback_base = temp.path().join("WCleaner").join("UpdateRollback");
        let exact = rollback_base.join("v1.0.0");
        let sibling_target = rollback_base.join("v9.9.9");
        std::fs::create_dir_all(&sibling_target).unwrap();
        std::fs::write(sibling_target.join("sentinel.txt"), "must survive").unwrap();
        wcleaner_windows::create_junction(&exact, &sibling_target.display().to_string()).unwrap();
        let journal = serde_json::json!({
            "previous_version": "1.0.0",
            "rollback_snapshot": exact.display().to_string(),
        });
        assert!(!cleanup_completed_rollback_snapshot(&journal, temp.path()));
        assert_eq!(
            std::fs::read_to_string(sibling_target.join("sentinel.txt")).unwrap(),
            "must survive"
        );
        assert!(wcleaner_windows::path_is_reparse_point(&exact));
    }

    #[test]
    fn capture_artifact_cleanup_removes_only_exact_files_and_preserves_unrelated_entries() {
        let temp = tempfile::tempdir().unwrap();
        let root = temp.path().join("artifacts");
        std::fs::create_dir_all(&root).unwrap();
        for name in [
            "capture.etl",
            "capture.segment-1.etl",
            "capture.xml",
            "capture.session-state.json",
            "capture.session-state.json.lock",
            "capture.providers.txt",
            "capture-control.request",
            "monitored-capture.json",
            "monitored-capture.json.tmp",
        ] {
            std::fs::write(root.join(name), name).unwrap();
        }
        std::fs::write(root.join("operator-notes.txt"), "must survive").unwrap();
        std::fs::write(
            root.join("capture.segment-abc.etl"),
            "not a product segment",
        )
        .unwrap();
        std::fs::create_dir(root.join("capture.segment-2.etl")).unwrap();

        let cleanup = cleanup_successful_capture_artifacts(&root);
        assert_eq!(cleanup["removed_files"].as_u64(), Some(9));
        assert_eq!(cleanup["recursive_delete_used"].as_bool(), Some(false));
        assert_eq!(cleanup["root_removed"].as_bool(), Some(false));
        assert_eq!(cleanup["preserved_entry_count"].as_u64(), Some(3));
        assert_eq!(
            std::fs::read_to_string(root.join("operator-notes.txt")).unwrap(),
            "must survive"
        );
        assert_eq!(
            std::fs::read_to_string(root.join("capture.segment-abc.etl")).unwrap(),
            "not a product segment"
        );
        assert!(root.join("capture.segment-2.etl").is_dir());
        assert!(!root.join("capture.etl").exists());
        assert!(!root.join("capture.segment-1.etl").exists());
        assert!(!root.join("monitored-capture.json").exists());
    }

    #[test]
    fn capture_artifact_root_reparse_detection_covers_junctions_before_canonicalization() {
        let temp = tempfile::tempdir().unwrap();
        let target = temp.path().join("real-artifacts");
        std::fs::create_dir_all(&target).unwrap();
        let link = temp.path().join("artifact-link");
        wcleaner_windows::create_junction(&link, &target.display().to_string()).unwrap();
        assert!(path_has_reparse_ancestor(&link));
        assert!(path_has_reparse_ancestor(&link.join("not-yet-created")));
        assert!(!path_has_reparse_ancestor(&target));
    }

    #[test]
    fn capture_artifact_conflicts_include_reserved_names_but_not_unrelated_files() {
        let temp = tempfile::tempdir().unwrap();
        let root = temp.path().join("artifacts");
        std::fs::create_dir_all(&root).unwrap();
        std::fs::write(root.join("capture-control.request"), "operator file").unwrap();
        std::fs::write(root.join("capture.segment-12.etl"), "old artifact").unwrap();
        std::fs::write(root.join("operator-notes.txt"), "unrelated").unwrap();
        std::fs::write(root.join("capture.segment-abc.etl"), "unrelated").unwrap();
        assert_eq!(
            conflicting_capture_artifact_entries(&root).unwrap(),
            vec![
                "capture-control.request".to_string(),
                "capture.segment-12.etl".to_string()
            ]
        );
    }

    #[test]
    fn capture_artifact_names_use_windows_case_insensitive_namespace() {
        for name in [
            "CAPTURE.ETL",
            "Capture.XML",
            "CAPTURE.SEGMENT-12.ETL",
            "Capture-Control.Request",
            "MONITORED-CAPTURE.JSON.TMP",
        ] {
            assert!(
                is_capture_artifact_file_name(name),
                "{name} should reserve the same Windows artifact namespace"
            );
        }
        assert!(!is_capture_artifact_file_name("Capture.segment-abc.etl"));
    }

    #[test]
    fn windows_command_argument_quoting_preserves_program_files_path() {
        let exe = r"C:\Program Files\WCleaner\wcleaner-cli.exe";
        assert_eq!(
            quote_windows_command_argument(exe),
            r#""C:\Program Files\WCleaner\wcleaner-cli.exe""#
        );
        assert_eq!(
            quote_windows_command_argument(r"C:\Tools\wcleaner-cli.exe"),
            r"C:\Tools\wcleaner-cli.exe"
        );
    }

    #[test]
    fn windows_command_argument_quoting_escapes_quotes_and_trailing_backslash() {
        assert_eq!(
            quote_windows_command_argument(r#"C:\Odd Path\quote"inside\"#),
            r#""C:\Odd Path\quote\"inside\\""#
        );
        assert_eq!(
            quote_windows_command_argument(r"C:\Path With Spaces\trailing\"),
            r#""C:\Path With Spaces\trailing\\""#
        );
    }

    #[test]
    fn update_package_kind_comes_from_signed_url_extension() {
        assert_eq!(
            UpdatePackageKind::from_url("https://updates.example.com/pkg.MSI?token=1").unwrap(),
            UpdatePackageKind::Msi
        );
        assert_eq!(
            UpdatePackageKind::from_url("https://updates.example.com/pkg.exe#fragment").unwrap(),
            UpdatePackageKind::Exe
        );
        assert!(UpdatePackageKind::from_url("https://updates.example.com/pkg.bin").is_err());
        assert!(UpdatePackageKind::from_url("https://updates.example.com/package").is_err());
        assert!(
            update_package_kind_from_path(std::path::Path::new("wcleaner-update-1.bin")).is_err()
        );
    }

    #[test]
    fn update_file_hash_is_streamed_without_loading_the_package() {
        let temp = tempfile::tempdir().unwrap();
        let path = temp.path().join("package.exe");
        std::fs::write(&path, b"abc").unwrap();
        let (size, digest) = sha256_file_hex(&path).unwrap();
        assert_eq!(size, 3);
        assert_eq!(
            digest,
            "ba7816bf8f01cfea414140de5dae2223b00361a396177a9cb410ff61f20015ad"
        );
    }

    #[test]
    fn update_staging_publishes_only_verified_packages() {
        const SHA256: &str = "ba7816bf8f01cfea414140de5dae2223b00361a396177a9cb410ff61f20015ad";
        struct FailingReader(bool);
        impl std::io::Read for FailingReader {
            fn read(&mut self, buffer: &mut [u8]) -> std::io::Result<usize> {
                if std::mem::replace(&mut self.0, true) {
                    return Err(std::io::Error::other("connection lost"));
                }
                buffer[..2].copy_from_slice(b"ab");
                Ok(2)
            }
        }

        let temp = tempfile::tempdir().unwrap();
        let staged = temp.path().join("wcleaner-update-1.exe");
        std::fs::write(&staged, b"previous package").unwrap();
        let assert_untouched = |detail: &str| {
            assert_eq!(
                std::fs::read(&staged).unwrap(),
                b"previous package",
                "{detail}"
            );
            assert_eq!(
                std::fs::read_dir(temp.path()).unwrap().count(),
                1,
                "{detail}: temporary file left behind"
            );
        };

        for (bytes, size) in [(&b"ab"[..], 3), (&b"abcd"[..], 3)] {
            let error = persist_verified_update_package(bytes, &staged, size, SHA256).unwrap_err();
            assert!(error.to_string().contains("size mismatch"), "{error}");
            assert_untouched("size mismatch");
        }
        let error = persist_verified_update_package(&b"abd"[..], &staged, 3, SHA256).unwrap_err();
        assert!(error.to_string().contains("sha256 mismatch"), "{error}");
        assert_untouched("sha256 mismatch");
        let error =
            persist_verified_update_package(FailingReader(false), &staged, 3, SHA256).unwrap_err();
        assert!(error.to_string().contains("connection lost"), "{error}");
        assert_untouched("interrupted download");

        persist_verified_update_package(&b"abc"[..], &staged, 3, SHA256).unwrap();
        assert_eq!(std::fs::read(&staged).unwrap(), b"abc");
        assert_eq!(std::fs::read_dir(temp.path()).unwrap().count(), 1);
    }

    /// Runs both checks `update apply` makes before launch, on a real signed
    /// Windows program, without starting an installer or touching update state.
    #[test]
    fn staged_signed_package_passes_the_apply_checks_for_both_path_forms() {
        let temp = tempfile::tempdir().unwrap();
        let staged = temp.path().join("wcleaner-update-1.exe");
        let source = std::fs::File::open(r"C:\Windows\System32\notepad.exe").unwrap();
        let (size, sha256) =
            sha256_file_hex(std::path::Path::new(r"C:\Windows\System32\notepad.exe")).unwrap();
        persist_verified_update_package(source, &staged, size, &sha256).unwrap();
        let signer = wcleaner_windows::authenticode_signature(&staged)
            .unwrap()
            .signer_thumbprint
            .expect("Windows programs are signed");
        let canonical = std::fs::canonicalize(&staged).unwrap();
        for path in [&staged, &canonical] {
            assert_eq!(
                verify_staged_update_package(path, &sha256, &signer).unwrap(),
                UpdatePackageKind::Exe
            );
            let error = verify_staged_update_package(path, &sha256, &"0".repeat(40)).unwrap_err();
            assert!(error.to_string().contains("signer mismatch"), "{error}");
        }
    }

    #[test]
    fn compatibility_silent_update_requires_complete_signed_settings() {
        let settings = wcleaner_core::settings::UiSettings::default();
        let error = compatibility_silent_update_trust(&settings).unwrap_err();
        assert!(error.to_string().contains("silent update requires"));

        let configured = wcleaner_core::settings::UiSettings {
            update_manifest_url: "https://updates.example.com/manifest.json".into(),
            update_signer_thumbprint: "a".repeat(40),
            update_verifying_key: "b".repeat(64),
            update_key_id: "test-key".into(),
            ..wcleaner_core::settings::UiSettings::default()
        };
        let trust = compatibility_silent_update_trust(&configured).unwrap();
        assert!(!trust.allow_unsigned);
        assert_eq!(trust.key_id.as_deref(), Some("test-key"));
    }
}
