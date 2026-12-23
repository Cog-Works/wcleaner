//! Shared Windows Tools catalog, availability policy, custom-tool store, and
//! launch-plan types.
//!
//! The data in this module is descriptive policy only. Process creation stays
//! behind the Windows adapter, and privileged launches use a typed tool id -
//! never a caller-supplied executable or argument list.

use serde::{Deserialize, Serialize};

pub const WINDOWS_TOOLS_MATRIX_SCHEMA_VERSION: u32 = 2;
pub const CUSTOM_WINDOWS_TOOLS_SCHEMA_VERSION: u32 = 1;
pub const CUSTOM_WINDOWS_TOOLS_PATH_ENV: &str = "WCLEANER_WINDOWS_TOOLS_CUSTOM_PATH";

#[derive(Clone, Copy, Debug, Eq, PartialEq, Ord, PartialOrd, Serialize, Deserialize)]
#[serde(rename_all = "kebab-case")]
pub enum ReferencePlatform {
    #[serde(rename = "windows-7-x86")]
    Windows7X86,
    #[serde(rename = "windows-7-x64")]
    Windows7X64,
    #[serde(rename = "windows-8-pro-x86")]
    Windows8ProX86,
    #[serde(rename = "windows-8-pro-x64")]
    Windows8ProX64,
    #[serde(rename = "windows-8-1-x86")]
    Windows81X86,
    #[serde(rename = "windows-8-1-x64")]
    Windows81X64,
    #[serde(rename = "windows-10-x86")]
    Windows10X86,
    #[serde(rename = "windows-10-x64")]
    Windows10X64,
    #[serde(rename = "windows-11-x64")]
    Windows11X64,
    #[serde(rename = "windows-server-2012-r2-x64")]
    WindowsServer2012R2X64,
}

impl ReferencePlatform {
    pub fn label(self) -> &'static str {
        match self {
            Self::Windows7X86 => "Windows 7 x86",
            Self::Windows7X64 => "Windows 7 x64",
            Self::Windows8ProX86 => "Windows 8 Pro x86",
            Self::Windows8ProX64 => "Windows 8 Pro x64",
            Self::Windows81X86 => "Windows 8.1 x86",
            Self::Windows81X64 => "Windows 8.1 x64",
            Self::Windows10X86 => "Windows 10 x86",
            Self::Windows10X64 => "Windows 10 x64",
            Self::Windows11X64 => "Windows 11 x64",
            Self::WindowsServer2012R2X64 => "Windows Server 2012 R2 x64",
        }
    }
}

pub const REFERENCE_PLATFORM_COLUMNS: [ReferencePlatform; 10] = [
    ReferencePlatform::Windows7X86,
    ReferencePlatform::Windows7X64,
    ReferencePlatform::Windows8ProX86,
    ReferencePlatform::Windows8ProX64,
    ReferencePlatform::Windows81X86,
    ReferencePlatform::Windows81X64,
    ReferencePlatform::Windows10X86,
    ReferencePlatform::Windows10X64,
    ReferencePlatform::Windows11X64,
    ReferencePlatform::WindowsServer2012R2X64,
];

fn all_reference_platforms() -> Vec<ReferencePlatform> {
    REFERENCE_PLATFORM_COLUMNS.to_vec()
}

fn client_reference_platforms() -> Vec<ReferencePlatform> {
    REFERENCE_PLATFORM_COLUMNS
        .into_iter()
        .filter(|platform| *platform != ReferencePlatform::WindowsServer2012R2X64)
        .collect()
}

#[derive(Clone, Copy, Debug, Eq, PartialEq, Serialize, Deserialize)]
#[serde(rename_all = "kebab-case")]
pub enum WindowsToolOrigin {
    Builtin,
    Custom,
}

#[derive(Clone, Debug, Eq, PartialEq, Serialize, Deserialize)]
pub struct WindowsToolSpec {
    pub id: String,
    pub name: String,
    pub program: String,
    pub arguments: Vec<String>,
    pub requires_elevation: bool,
    /// WCleaner's per-tool confirmation policy for potentially mutating
    /// workflows. This is neither a complete capability proof nor a claim that
    /// process creation alone mutates anything. Check Disk is capability-classified
    /// here; the typed launch invocation separately records whether the selected
    /// options mutate.
    pub changes_system_state: bool,
    /// Compatibility summary for the previous schema. The authoritative data
    /// is `reference_platforms`.
    pub server_unavailable: bool,
    pub side_effect: String,
    pub category: String,
    pub manual_section: Option<String>,
    pub help_summary: String,
    pub completion_behavior: String,
    pub console_backed: bool,
    pub repair_capable: bool,
    pub origin: WindowsToolOrigin,
    pub reference_platforms: Vec<ReferencePlatform>,
    /// Literal edition/scope annotation from the reference table when one
    /// cannot be represented as another OS/architecture column.
    pub reference_platform_note: Option<String>,
}

struct BuiltinToolDefinition {
    id: &'static str,
    name: &'static str,
    program: &'static str,
    arguments: &'static [&'static str],
    requires_elevation: bool,
    changes_system_state: bool,
    side_effect: &'static str,
    category: &'static str,
    manual_section: &'static str,
    help_summary: &'static str,
    completion_behavior: &'static str,
    console_backed: bool,
    repair_capable: bool,
    reference_platforms: Vec<ReferencePlatform>,
    reference_platform_note: Option<&'static str>,
}

fn builtin_spec(definition: BuiltinToolDefinition) -> WindowsToolSpec {
    WindowsToolSpec {
        id: definition.id.into(),
        name: definition.name.into(),
        program: definition.program.into(),
        arguments: definition
            .arguments
            .iter()
            .map(|argument| (*argument).into())
            .collect(),
        requires_elevation: definition.requires_elevation,
        changes_system_state: definition.changes_system_state,
        server_unavailable: !definition
            .reference_platforms
            .contains(&ReferencePlatform::WindowsServer2012R2X64),
        side_effect: definition.side_effect.into(),
        category: definition.category.into(),
        manual_section: Some(definition.manual_section.into()),
        help_summary: definition.help_summary.into(),
        completion_behavior: definition.completion_behavior.into(),
        console_backed: definition.console_backed,
        repair_capable: definition.repair_capable,
        origin: WindowsToolOrigin::Builtin,
        reference_platforms: definition.reference_platforms,
        reference_platform_note: definition.reference_platform_note.map(str::to_string),
    }
}
/// The 22 rows documented in the reference manual's Windows Tools matrix.
/// Help text is original, concise operational guidance rather than a copy of
/// the vendor manual.
static BUILTIN_CATALOG: std::sync::LazyLock<Vec<WindowsToolSpec>> =
    std::sync::LazyLock::new(build_builtin_windows_tools_catalog);

pub fn builtin_windows_tools_catalog() -> &'static [WindowsToolSpec] {
    &BUILTIN_CATALOG
}

fn build_builtin_windows_tools_catalog() -> Vec<WindowsToolSpec> {
    let all = all_reference_platforms();
    let clients = client_reference_platforms();
    let mut malicious_removal_platforms = all.clone();
    malicious_removal_platforms.retain(|platform| {
        !matches!(
            platform,
            ReferencePlatform::Windows8ProX86 | ReferencePlatform::Windows81X86
        )
    });
    let mut dism_platforms = all.clone();
    dism_platforms.retain(|platform| {
        !matches!(
            platform,
            ReferencePlatform::Windows7X86 | ReferencePlatform::Windows7X64
        )
    });

    vec![
        builtin_spec(BuiltinToolDefinition {
            id: "system-restore",
            name: "System Restore",
            program: r"C:\Windows\System32\rstrui.exe",
            arguments: &[],
            requires_elevation: true,
            changes_system_state: true,
            side_effect: "restore-point choices are made in the elevated tool after launch; launch does not restore anything",
            category: "recovery",
            manual_section: "5.3.1",
            help_summary: "Opens Windows System Restore so the user can inspect or choose restore points.",
            completion_behavior: "restore completion is decided and reported by System Restore after user choices; process launch is not restoration",
            console_backed: false,
            repair_capable: true,
            reference_platforms: clients.clone(),
            reference_platform_note: None,
        }),
        builtin_spec(BuiltinToolDefinition {
            id: "network-information",
            name: "Network Information",
            program: r"C:\Windows\System32\ipconfig.exe",
            arguments: &["/all"],
            requires_elevation: false,
            changes_system_state: false,
            side_effect: "read-only network inventory",
            category: "network",
            manual_section: "5.3.2",
            help_summary: "Shows the full TCP/IP configuration for network adapters.",
            completion_behavior: "the command normally exits after printing inventory; process exit is not a repair result",
            console_backed: true,
            repair_capable: false,
            reference_platforms: all.clone(),
            reference_platform_note: None,
        }),
        builtin_spec(BuiltinToolDefinition {
            id: "security-center",
            name: "Security Center",
            program: r"C:\Windows\System32\control.exe",
            arguments: &[r"C:\Windows\System32\wscui.cpl"],
            requires_elevation: false,
            changes_system_state: false,
            side_effect: "opens Security Center/Security and Maintenance",
            category: "security",
            manual_section: "5.3.3",
            help_summary: "Opens the operating-system security status and antivirus/firewall management surface.",
            completion_behavior: "opening the security dashboard has no repair-completion semantics",
            console_backed: false,
            repair_capable: false,
            reference_platforms: clients.clone(),
            reference_platform_note: None,
        }),
        builtin_spec(BuiltinToolDefinition {
            id: "system-properties",
            name: "System Properties",
            program: r"C:\Windows\System32\SystemPropertiesAdvanced.exe",
            arguments: &[],
            requires_elevation: true,
            changes_system_state: false,
            side_effect: "opens system properties",
            category: "system",
            manual_section: "5.3.4",
            help_summary: "Opens advanced system properties for computer, hardware, performance, and profile settings.",
            completion_behavior: "the control panel is interactive; process exit does not mean settings changed",
            console_backed: false,
            repair_capable: false,
            reference_platforms: all.clone(),
            reference_platform_note: None,
        }),
        builtin_spec(BuiltinToolDefinition {
            id: "system-information",
            name: "System Information",
            program: r"C:\Windows\System32\msinfo32.exe",
            arguments: &[],
            requires_elevation: false,
            changes_system_state: false,
            side_effect: "read-only system inventory",
            category: "diagnostics",
            manual_section: "5.3.5",
            help_summary: "Shows hardware, component, driver, and software-environment inventory.",
            completion_behavior: "inventory inspection has no repair-completion semantics",
            console_backed: false,
            repair_capable: false,
            reference_platforms: all.clone(),
            reference_platform_note: None,
        }),
        builtin_spec(BuiltinToolDefinition {
            id: "netstat",
            name: "TCP/IP Netstat Command",
            program: r"C:\Windows\System32\netstat.exe",
            arguments: &["-ano"],
            requires_elevation: false,
            changes_system_state: false,
            side_effect: "read-only network socket inventory",
            category: "network",
            manual_section: "5.3.6",
            help_summary: "Lists active TCP/UDP endpoints and owning process ids.",
            completion_behavior: "the command normally exits after printing inventory; process exit is not a repair result",
            console_backed: true,
            repair_capable: false,
            reference_platforms: all.clone(),
            reference_platform_note: None,
        }),
        builtin_spec(BuiltinToolDefinition {
            id: "on-screen-keyboard",
            name: "On-Screen Keyboard",
            program: r"C:\Windows\System32\osk.exe",
            arguments: &[],
            requires_elevation: false,
            changes_system_state: false,
            side_effect: "opens accessibility keyboard",
            category: "accessibility",
            manual_section: "5.3.7",
            help_summary: "Starts the on-screen accessibility keyboard.",
            completion_behavior: "the utility remains interactive and has no repair-completion semantics",
            console_backed: false,
            repair_capable: false,
            reference_platforms: all.clone(),
            reference_platform_note: None,
        }),
        builtin_spec(BuiltinToolDefinition {
            id: "disk-defragmenter",
            name: "Disk Defragmenter",
            program: r"C:\Windows\System32\dfrgui.exe",
            arguments: &[],
            requires_elevation: true,
            changes_system_state: false,
            side_effect: "opens optimizer; launch does not optimize drives",
            category: "maintenance",
            manual_section: "5.3.8",
            help_summary: "Opens Optimize Drives for fragmentation analysis and optimization choices.",
            completion_behavior: "optimization starts only after choices in the operating-system tool; launch is not optimization completion",
            console_backed: false,
            repair_capable: false,
            reference_platforms: all.clone(),
            reference_platform_note: None,
        }),
        builtin_spec(BuiltinToolDefinition {
            id: "services",
            name: "Services",
            program: r"C:\Windows\System32\mmc.exe",
            arguments: &[r"C:\Windows\System32\services.msc"],
            requires_elevation: true,
            changes_system_state: false,
            side_effect: "opens services console; launch does not change services",
            category: "administration",
            manual_section: "5.3.9",
            help_summary: "Opens the Services management console for viewing and administering service state.",
            completion_behavior: "service changes are separate user actions in the console; process exit is not a completed service operation",
            console_backed: false,
            repair_capable: false,
            reference_platforms: all.clone(),
            reference_platform_note: None,
        }),
        builtin_spec(BuiltinToolDefinition {
            id: "shared-folders",
            name: "Shared Folders",
            program: r"C:\Windows\System32\mmc.exe",
            arguments: &[r"C:\Windows\System32\fsmgmt.msc"],
            requires_elevation: true,
            changes_system_state: false,
            side_effect: "opens shared folders console",
            category: "administration",
            manual_section: "5.3.10",
            help_summary: "Opens the Shared Folders console for shares, sessions, and open files.",
            completion_behavior: "share or session changes are separate user actions in the console; process exit is not completion evidence",
            console_backed: false,
            repair_capable: false,
            reference_platforms: all.clone(),
            reference_platform_note: None,
        }),
        builtin_spec(BuiltinToolDefinition {
            id: "group-policy",
            name: "Group Policy",
            program: r"C:\Windows\System32\mmc.exe",
            arguments: &[r"C:\Windows\System32\gpedit.msc"],
            requires_elevation: true,
            changes_system_state: false,
            side_effect: "opens policy editor; launch does not change policy",
            category: "administration",
            manual_section: "5.3.11",
            help_summary: "Opens the local Group Policy editor on editions where the snap-in is present.",
            completion_behavior: "policy changes are separate user actions in the editor; process exit is not completion evidence",
            console_backed: false,
            repair_capable: false,
            reference_platforms: all.clone(),
            reference_platform_note: Some(
                "manual table annotates the Windows 8.1 x64 cell as (Pro); editions without gpedit.msc are disabled by file evidence",
            ),
        }),
        builtin_spec(BuiltinToolDefinition {
            id: "windows-components",
            name: "Add/Remove Windows Components",
            program: r"C:\Windows\System32\OptionalFeatures.exe",
            arguments: &[],
            requires_elevation: true,
            changes_system_state: true,
            side_effect: "feature enable/disable choices are made in the elevated tool after launch",
            category: "system",
            manual_section: "5.3.12",
            help_summary: "Opens the Windows Features dialog for adding or removing operating-system components.",
            completion_behavior: "feature changes are applied only after user choices in the operating-system tool; process exit is not completion evidence",
            console_backed: false,
            repair_capable: false,
            reference_platforms: clients.clone(),
            reference_platform_note: None,
        }),
        builtin_spec(BuiltinToolDefinition {
            id: "malicious-software-removal",
            name: "Microsoft Windows Malicious Software Removal Tool",
            program: r"C:\Windows\System32\mrt.exe",
            arguments: &[],
            requires_elevation: true,
            changes_system_state: true,
            side_effect: "scan/removal choices are made in the tool after launch",
            category: "security",
            manual_section: "5.3.13",
            help_summary: "Starts the Microsoft malicious software scan/removal utility.",
            completion_behavior: "scan or removal outcomes must be read from the tool after it finishes; process launch is neither scan nor removal completion",
            console_backed: false,
            repair_capable: true,
            reference_platforms: malicious_removal_platforms,
            reference_platform_note: None,
        }),
        builtin_spec(BuiltinToolDefinition {
            id: "backup-restore",
            name: "Windows Backup and Restore",
            program: r"C:\Windows\System32\control.exe",
            arguments: &["/name", "Microsoft.BackupAndRestore"],
            requires_elevation: false,
            changes_system_state: false,
            side_effect: "opens backup settings; backup/restore actions can require elevation and are separate choices after launch",
            category: "recovery",
            manual_section: "5.3.14",
            help_summary: "Opens the operating-system backup and restore control panel; launching the panel does not start a backup or restore.",
            completion_behavior: "backup or restore completion is controlled by Windows after user choices; process launch is neither",
            console_backed: false,
            repair_capable: true,
            reference_platforms: clients.clone(),
            reference_platform_note: None,
        }),
        builtin_spec(BuiltinToolDefinition {
            id: "task-scheduler",
            name: "Task Scheduler",
            program: r"C:\Windows\System32\mmc.exe",
            arguments: &[r"C:\Windows\System32\taskschd.msc"],
            requires_elevation: true,
            changes_system_state: false,
            side_effect: "opens task scheduler; launch does not change tasks",
            category: "administration",
            manual_section: "5.3.15",
            help_summary: "Opens Task Scheduler for inspection and management of scheduled tasks.",
            completion_behavior: "task changes are separate user actions in the console; process exit is not completion evidence",
            console_backed: false,
            repair_capable: false,
            reference_platforms: all.clone(),
            reference_platform_note: None,
        }),
        builtin_spec(BuiltinToolDefinition {
            id: "check-disk",
            name: "Check Disk",
            program: r"C:\Windows\System32\chkdsk.exe",
            arguments: &[],
            requires_elevation: true,
            changes_system_state: true,
            side_effect: "read-only scan of the Windows system volume by default in WCleaner; repair requires an explicit volume and repair mode",
            category: "maintenance",
            manual_section: "5.3.16",
            help_summary: "Checks a volume for file-system errors. WCleaner defaults to read-only scan arguments and requires explicit repair options for /f or /r.",
            completion_behavior: "chkdsk completion is the exit/result of the console tool after scan or repair; process launch alone is not completion",
            console_backed: true,
            repair_capable: true,
            reference_platforms: all.clone(),
            reference_platform_note: None,
        }),
        builtin_spec(BuiltinToolDefinition {
            id: "system-file-checker",
            name: "System File Checker",
            program: r"C:\Windows\System32\sfc.exe",
            arguments: &["/scannow"],
            requires_elevation: true,
            changes_system_state: true,
            side_effect: "starts system file verification and may repair operating-system files",
            category: "repair",
            manual_section: "5.3.17",
            help_summary: "Starts Windows system-file verification and repair.",
            completion_behavior: "sfc must finish and report its own result; spawning it is never proof that verification or repair completed",
            console_backed: true,
            repair_capable: true,
            reference_platforms: all.clone(),
            reference_platform_note: None,
        }),
        builtin_spec(BuiltinToolDefinition {
            id: "disk-cleanup",
            name: "Disk Cleanup",
            program: r"C:\Windows\System32\cleanmgr.exe",
            arguments: &[],
            requires_elevation: true,
            changes_system_state: true,
            side_effect: "cleanup choices are made in the tool after launch",
            category: "maintenance",
            manual_section: "5.3.18",
            help_summary: "Opens Disk Cleanup so the user can review removable categories.",
            completion_behavior: "cleanup happens only after user choices in the operating-system tool; launch is not cleanup completion",
            console_backed: false,
            repair_capable: true,
            reference_platforms: all.clone(),
            reference_platform_note: None,
        }),
        builtin_spec(BuiltinToolDefinition {
            id: "resource-monitor",
            name: "Resource Monitor",
            program: r"C:\Windows\System32\resmon.exe",
            arguments: &[],
            requires_elevation: false,
            changes_system_state: false,
            side_effect: "opens resource monitoring; full all-user data and process suspend/end actions can require elevation or separate choices inside the tool",
            category: "diagnostics",
            manual_section: "5.3.19",
            help_summary: "Opens live CPU, memory, disk, and network resource monitoring. Basic monitoring can start unelevated, while complete cross-user data or process-control actions can require more privilege.",
            completion_behavior: "monitoring is interactive and has no repair-completion semantics; any process-control action is separate from launch",
            console_backed: false,
            repair_capable: false,
            reference_platforms: all.clone(),
            reference_platform_note: None,
        }),
        builtin_spec(BuiltinToolDefinition {
            id: "dism-restore-health",
            name: "Deployment Image Servicing and Management",
            program: r"C:\Windows\System32\dism.exe",
            arguments: &["/online", "/cleanup-image", "/restorehealth"],
            requires_elevation: true,
            changes_system_state: true,
            side_effect: "starts image repair; launch is not proof of completed repair",
            category: "repair",
            manual_section: "5.3.20",
            help_summary: "Starts the documented online image restore-health workflow.",
            completion_behavior: "DISM must finish and report its own result; spawning it is never proof of image repair completion",
            console_backed: true,
            repair_capable: true,
            reference_platforms: dism_platforms,
            reference_platform_note: None,
        }),
        builtin_spec(BuiltinToolDefinition {
            id: "flush-dns",
            name: "Flush DNS cache",
            program: r"C:\Windows\System32\ipconfig.exe",
            arguments: &["/flushdns"],
            requires_elevation: true,
            changes_system_state: true,
            side_effect: "clears the local DNS resolver cache",
            category: "network",
            manual_section: "5.3.21",
            help_summary: "Clears the local DNS resolver cache.",
            completion_behavior: "the command's own exit/report is the completion evidence; process launch alone is not proof the cache was cleared",
            console_backed: true,
            repair_capable: false,
            reference_platforms: all.clone(),
            reference_platform_note: None,
        }),
        builtin_spec(BuiltinToolDefinition {
            id: "directx-diagnostic",
            name: "DirectX info and diagnostic",
            program: r"C:\Windows\System32\dxdiag.exe",
            arguments: &[],
            requires_elevation: false,
            changes_system_state: false,
            side_effect: "read-only DirectX diagnostics",
            category: "diagnostics",
            manual_section: "5.3.22",
            help_summary: "Opens DirectX diagnostic information for display, sound, and input devices.",
            completion_behavior: "diagnostic inspection has no repair-completion semantics",
            console_backed: false,
            repair_capable: false,
            reference_platforms: all,
            reference_platform_note: None,
        }),
    ]
}

#[derive(Clone, Debug, Default, Eq, PartialEq, Serialize, Deserialize)]
#[serde(rename_all = "kebab-case")]
pub enum CheckDiskMode {
    #[default]
    ReadOnly,
    Repair,
    RepairScanBadSectors,
}

#[derive(Clone, Debug, Eq, PartialEq, Serialize, Deserialize)]
pub struct WindowsToolLaunchSpec {
    pub tool_id: String,
    #[serde(default)]
    pub check_disk_volume: Option<String>,
    #[serde(default)]
    pub check_disk_mode: CheckDiskMode,
}

impl WindowsToolLaunchSpec {
    pub fn for_tool(tool_id: impl Into<String>) -> Self {
        Self {
            tool_id: tool_id.into(),
            check_disk_volume: None,
            check_disk_mode: CheckDiskMode::ReadOnly,
        }
    }

    pub fn has_valid_shape(&self) -> bool {
        valid_tool_id(&self.tool_id)
            && self
                .check_disk_volume
                .as_deref()
                .map(|volume| normalize_check_disk_volume(volume).is_ok())
                .unwrap_or(true)
            && (self.check_disk_mode == CheckDiskMode::ReadOnly || self.check_disk_volume.is_some())
            && (self.tool_id == "check-disk"
                || (self.check_disk_volume.is_none()
                    && self.check_disk_mode == CheckDiskMode::ReadOnly))
    }
}

pub fn normalize_windows_tool_launch_spec(
    spec: &WindowsToolLaunchSpec,
) -> Result<WindowsToolLaunchSpec, String> {
    if !valid_tool_id(&spec.tool_id) {
        return Err("tool id must be 3..=64 lowercase ascii letters, digits, or hyphens".into());
    }
    let volume = spec
        .check_disk_volume
        .as_deref()
        .map(normalize_check_disk_volume)
        .transpose()?;
    let normalized = WindowsToolLaunchSpec {
        tool_id: spec.tool_id.clone(),
        check_disk_volume: volume,
        check_disk_mode: spec.check_disk_mode.clone(),
    };
    if !normalized.has_valid_shape() {
        return Err(match normalized.tool_id.as_str() {
            "check-disk" => {
                "Check Disk repair modes require an explicit drive-letter volume".into()
            }
            _ => "Check Disk volume/mode options are valid only for the check-disk tool".into(),
        });
    }
    Ok(normalized)
}

/// Normalize a conservative drive-letter volume accepted by the typed Check
/// Disk workflow. Mount-point paths are deliberately outside this launcher
/// slice because they need richer path and reparse-point validation.
pub fn normalize_check_disk_volume(volume: &str) -> Result<String, String> {
    let mut chars = volume.chars();
    let Some(letter) = chars.next() else {
        return Err("Check Disk volume must be a drive letter such as C:".into());
    };
    if !letter.is_ascii_alphabetic() {
        return Err("Check Disk volume must start with an ASCII drive letter".into());
    }
    let remainder = chars.as_str();
    if remainder != ":" && remainder != r":\" && remainder != ":/" {
        return Err(
            "Check Disk volume must be a drive letter such as C:; mount points are not supported by this launcher"
                .into(),
        );
    }
    Ok(format!("{}:", letter.to_ascii_uppercase()))
}

fn valid_tool_id(id: &str) -> bool {
    (3..=64).contains(&id.len())
        && id
            .bytes()
            .all(|byte| byte.is_ascii_lowercase() || byte.is_ascii_digit() || byte == b'-')
        && !id.starts_with('-')
        && !id.ends_with('-')
}

#[derive(Clone, Debug, Eq, PartialEq, Serialize, Deserialize)]
pub struct WindowsToolLaunchInvocation {
    pub tool_id: String,
    pub program: String,
    pub arguments: Vec<String>,
    pub requires_elevation: bool,
    /// Whether this exact selected argument set is expected to mutate state.
    pub changes_system_state: bool,
    /// Whether the tool is capable of mutation in some workflow, independent
    /// of the selected argument set.
    pub capability_changes_system_state: bool,
    pub confirmation_required: bool,
    pub console_backed: bool,
    pub repair_capable: bool,
    pub side_effect: String,
    pub completion_behavior: String,
    pub launch_is_completion: bool,
    pub check_disk_mode: CheckDiskMode,
    pub check_disk_volume: Option<String>,
}

pub fn resolve_windows_tool_launch(
    spec: &WindowsToolSpec,
    launch_spec: &WindowsToolLaunchSpec,
) -> Result<WindowsToolLaunchInvocation, String> {
    let launch_spec = normalize_windows_tool_launch_spec(launch_spec)?;
    if spec.id != launch_spec.tool_id {
        return Err(format!(
            "launch spec {} does not match tool {}",
            launch_spec.tool_id, spec.id
        ));
    }
    let mut arguments = spec.arguments.clone();
    let mut selected_changes_state = spec.changes_system_state;
    if spec.id == "check-disk" {
        if let Some(volume) = &launch_spec.check_disk_volume {
            arguments.push(volume.clone());
        }
        match launch_spec.check_disk_mode {
            CheckDiskMode::ReadOnly => {
                selected_changes_state = false;
            }
            CheckDiskMode::Repair => {
                arguments.push("/f".into());
                selected_changes_state = true;
            }
            CheckDiskMode::RepairScanBadSectors => {
                arguments.push("/r".into());
                selected_changes_state = true;
            }
        }
    }
    let confirmation_required = if spec.id == "check-disk" {
        selected_changes_state
    } else {
        spec.changes_system_state
    };
    Ok(WindowsToolLaunchInvocation {
        tool_id: spec.id.clone(),
        program: spec.program.clone(),
        arguments,
        requires_elevation: spec.requires_elevation,
        changes_system_state: selected_changes_state,
        capability_changes_system_state: spec.changes_system_state,
        confirmation_required,
        console_backed: spec.console_backed,
        repair_capable: spec.repair_capable,
        side_effect: spec.side_effect.clone(),
        completion_behavior: spec.completion_behavior.clone(),
        launch_is_completion: false,
        check_disk_mode: launch_spec.check_disk_mode,
        check_disk_volume: launch_spec.check_disk_volume,
    })
}

#[derive(Clone, Debug, Eq, PartialEq, Serialize)]
pub struct WindowsToolStatus {
    #[serde(flatten)]
    pub spec: WindowsToolSpec,
    pub available: bool,
    pub availability_detail: String,
    pub reference_platform: Option<ReferencePlatform>,
    pub reference_result: String,
}

#[derive(Clone, Debug, Eq, PartialEq, Serialize, Deserialize)]
pub struct WindowsToolsHostPlatform {
    pub product_name: Option<String>,
    pub major_version: Option<u32>,
    pub minor_version: Option<u32>,
    pub build_number: Option<u32>,
    /// Architecture of the native operating-system image.
    pub architecture: String,
    /// Architecture of the running WCleaner process. On WOW64 this differs
    /// from `architecture`, and file-system redirection can affect launch evidence.
    pub process_architecture: String,
    pub server: bool,
}

impl WindowsToolsHostPlatform {
    pub fn reference_platform(&self) -> Option<ReferencePlatform> {
        let arch = self.architecture.to_ascii_lowercase();
        let x64 = matches!(arch.as_str(), "x86_64" | "amd64");
        let x86 = matches!(arch.as_str(), "x86" | "i386" | "i686");
        let major = self.major_version?;
        let minor = self.minor_version?;
        if self.server {
            // Server 2012 R2 is NT 6.3 and Server 2016+ are NT 10.x. Plain
            // Server 2012 (NT 6.2) and older server families are outside the
            // documented matrix and must not inherit the 2012 R2 column.
            let at_least_server_2012_r2 = major > 6 || (major == 6 && minor >= 3);
            return (x64 && at_least_server_2012_r2)
                .then_some(ReferencePlatform::WindowsServer2012R2X64);
        }
        if (major, minor) == (6, 2) {
            // The manual documents only Windows 8 Pro. ProductName is part of
            // the host evidence; when it is unavailable or names another
            // edition, do not guess the Pro column.
            let product = self.product_name.as_deref()?.to_ascii_lowercase();
            if !(product.contains(" pro") || product.contains("professional")) {
                return None;
            }
            return if x64 {
                Some(ReferencePlatform::Windows8ProX64)
            } else if x86 {
                Some(ReferencePlatform::Windows8ProX86)
            } else {
                None
            };
        }
        match (major, minor, x64, x86) {
            (6, 1, true, _) => Some(ReferencePlatform::Windows7X64),
            (6, 1, _, true) => Some(ReferencePlatform::Windows7X86),
            (6, 3, true, _) => Some(ReferencePlatform::Windows81X64),
            (6, 3, _, true) => Some(ReferencePlatform::Windows81X86),
            (10, 0, true, _) if self.build_number.is_some_and(|build| build >= 22000) => {
                Some(ReferencePlatform::Windows11X64)
            }
            (10, 0, true, _) => Some(ReferencePlatform::Windows10X64),
            (10, 0, _, true) => Some(ReferencePlatform::Windows10X86),
            _ => None,
        }
    }

    pub fn reference_platform_detail(&self) -> String {
        let Some(platform) = self.reference_platform() else {
            return "host is outside the documented reference platform matrix".into();
        };
        if self.server && !matches!((self.major_version, self.minor_version), (Some(6), Some(3))) {
            return format!(
                "{} is the closest documented server column; using it for this server host is a compatibility inference, not direct per-version evidence",
                platform.label()
            );
        }
        format!("host maps to documented column {}", platform.label())
    }
}

pub fn evaluate_windows_tool(
    spec: &WindowsToolSpec,
    host: &WindowsToolsHostPlatform,
    files_exist: bool,
) -> WindowsToolStatus {
    let reference_platform = host.reference_platform();
    if spec.origin == WindowsToolOrigin::Custom {
        return WindowsToolStatus {
            available: files_exist,
            availability_detail: if files_exist {
                "custom user-defined tool executable exists".into()
            } else {
                "custom user-defined tool executable was not found".into()
            },
            reference_platform,
            reference_result: "custom_user_defined_not_in_reference_matrix".into(),
            spec: spec.clone(),
        };
    }
    let Some(platform) = reference_platform else {
        return WindowsToolStatus {
            available: false,
            availability_detail:
                "host is outside the documented reference platform matrix; tool disabled rather than guessed"
                    .into(),
            reference_platform,
            reference_result: "outside_reference_matrix".into(),
            spec: spec.clone(),
        };
    };
    if !spec.reference_platforms.contains(&platform) {
        return WindowsToolStatus {
            available: false,
            availability_detail: format!(
                "not available in the reference matrix for {}",
                platform.label()
            ),
            reference_platform,
            reference_result: "unsupported_by_reference_matrix".into(),
            spec: spec.clone(),
        };
    }
    if !files_exist {
        return WindowsToolStatus {
            available: false,
            availability_detail: "executable or management console file was not found".into(),
            reference_platform,
            reference_result: "supported_but_files_missing".into(),
            spec: spec.clone(),
        };
    }
    WindowsToolStatus {
        available: true,
        availability_detail: "available".into(),
        reference_platform,
        reference_result: "supported_by_reference_matrix".into(),
        spec: spec.clone(),
    }
}

#[derive(Clone, Debug, Eq, PartialEq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct CustomWindowsTool {
    pub id: String,
    pub name: String,
    pub program: String,
    #[serde(default)]
    pub arguments: Vec<String>,
    #[serde(default = "default_custom_changes_system_state")]
    pub changes_system_state: bool,
    #[serde(default)]
    pub description: String,
}

fn default_custom_changes_system_state() -> bool {
    true
}

fn valid_text(value: &str, max_len: usize) -> bool {
    !value.is_empty()
        && value.chars().count() <= max_len
        && !value.chars().any(|character| character.is_control())
}

pub fn validate_custom_windows_tool(tool: &CustomWindowsTool) -> Result<(), String> {
    if !valid_tool_id(&tool.id) {
        return Err(
            "custom tool id must be 3..=64 lowercase ascii letters, digits, or hyphens".into(),
        );
    }
    if builtin_windows_tools_catalog()
        .iter()
        .any(|builtin| builtin.id == tool.id)
    {
        return Err(format!(
            "custom tool id {:?} conflicts with a built-in Windows tool",
            tool.id
        ));
    }
    if !valid_text(&tool.name, 128) {
        return Err("custom tool name must be 1..=128 chars without control characters".into());
    }
    if !valid_text(&tool.program, 1024) {
        return Err("custom tool program must be 1..=1024 chars without control characters".into());
    }
    let bytes = tool.program.as_bytes();
    let drive_absolute = bytes.len() >= 3
        && bytes[0].is_ascii_alphabetic()
        && bytes[1] == b':'
        && matches!(bytes[2], b'\\' | b'/');
    let normalized_prefix = tool.program.replace('/', "\\");
    let device_or_extended_path =
        normalized_prefix.starts_with(r"\\?\") || normalized_prefix.starts_with(r"\\.\");
    let unc_absolute = tool.program.starts_with(r"\\") && !device_or_extended_path;
    let unexpected_colon = if drive_absolute {
        tool.program[2..].contains(':')
    } else {
        tool.program.contains(':')
    };
    if (!drive_absolute && !unc_absolute)
        || device_or_extended_path
        || unexpected_colon
        || tool
            .program
            .chars()
            .any(|character| matches!(character, '<' | '>' | '|' | '?' | '*' | '"'))
    {
        return Err(
            "custom tool program must be an absolute drive or UNC path without wildcard/quote/redirection/stream characters"
                .into(),
        );
    }
    if !tool.program.to_ascii_lowercase().ends_with(".exe") {
        return Err(
            "custom tools currently require a direct .exe path; shell scripts and document associations are not accepted"
                .into(),
        );
    }
    for argument in &tool.arguments {
        if argument.chars().count() > 1024
            || argument.chars().any(|character| character.is_control())
        {
            return Err(
                "custom tool arguments must be at most 1024 chars without control characters"
                    .into(),
            );
        }
    }
    if tool.description.chars().count() > 512
        || tool
            .description
            .chars()
            .any(|character| character.is_control())
    {
        return Err(
            "custom tool description must be at most 512 chars without control characters".into(),
        );
    }
    Ok(())
}

pub fn validate_custom_windows_tool_set(tools: &[CustomWindowsTool]) -> Result<(), String> {
    let mut ids = std::collections::BTreeSet::new();
    for tool in tools {
        validate_custom_windows_tool(tool)?;
        if !ids.insert(tool.id.clone()) {
            return Err(format!("duplicate custom Windows tool id {:?}", tool.id));
        }
    }
    Ok(())
}

pub fn custom_windows_tool_spec(tool: &CustomWindowsTool) -> WindowsToolSpec {
    let description = if tool.description.trim().is_empty() {
        "user-defined custom tool".to_string()
    } else {
        tool.description.trim().to_string()
    };
    WindowsToolSpec {
        id: tool.id.clone(),
        name: tool.name.clone(),
        program: tool.program.clone(),
        arguments: tool.arguments.clone(),
        requires_elevation: false,
        changes_system_state: tool.changes_system_state,
        server_unavailable: false,
        side_effect: format!(
            "user-defined tool; WCleaner validates only process launch, not actions inside the tool. {description}"
        ),
        category: "custom".into(),
        manual_section: None,
        help_summary: description,
        completion_behavior:
            "completion belongs to the user-defined tool; WCleaner never treats process launch as completion"
                .into(),
        // Request a dedicated console for console-subsystem executables.
        // Windows GUI applications do not attach to it.
        console_backed: true,
        repair_capable: false,
        origin: WindowsToolOrigin::Custom,
        reference_platforms: Vec::new(),
        reference_platform_note: None,
    }
}

#[derive(Clone, Debug, Eq, PartialEq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct CustomWindowsToolsDocument {
    pub schema_version: u32,
    #[serde(default)]
    pub tools: Vec<CustomWindowsTool>,
}

pub fn load_custom_windows_tools(path: &std::path::Path) -> Result<Vec<CustomWindowsTool>, String> {
    if !path.exists() {
        return Ok(Vec::new());
    }
    let document = std::fs::read_to_string(path).map_err(|error| {
        format!(
            "failed to read custom Windows tools {}: {error}",
            path.display()
        )
    })?;
    let document: CustomWindowsToolsDocument =
        serde_json::from_str(&document).map_err(|error| {
            format!(
                "invalid custom Windows tools JSON {}: {error}",
                path.display()
            )
        })?;
    if document.schema_version != CUSTOM_WINDOWS_TOOLS_SCHEMA_VERSION {
        return Err(format!(
            "unsupported custom Windows tools schema version {}",
            document.schema_version
        ));
    }
    validate_custom_windows_tool_set(&document.tools)
        .map_err(|error| format!("invalid custom Windows tools {}: {error}", path.display()))?;
    Ok(document.tools)
}

pub fn save_custom_windows_tools(
    path: &std::path::Path,
    tools: &[CustomWindowsTool],
) -> Result<(), String> {
    validate_custom_windows_tool_set(tools)?;
    if let Some(parent) = path.parent() {
        std::fs::create_dir_all(parent)
            .map_err(|error| format!("failed to create {}: {error}", parent.display()))?;
    }
    let document = CustomWindowsToolsDocument {
        schema_version: CUSTOM_WINDOWS_TOOLS_SCHEMA_VERSION,
        tools: tools.to_vec(),
    };
    let encoded = serde_json::to_string_pretty(&document).map_err(|error| error.to_string())?;
    let file_name = path
        .file_name()
        .and_then(|name| name.to_str())
        .unwrap_or("windows-tools-custom.json");
    let temporary = path.with_file_name(format!(".{file_name}.tmp-{}", std::process::id()));
    if let Err(error) = std::fs::write(&temporary, format!("{encoded}\n")) {
        let _ = std::fs::remove_file(&temporary);
        return Err(format!(
            "failed to write temporary custom Windows tools file {}: {error}",
            temporary.display()
        ));
    }
    std::fs::rename(&temporary, path).map_err(|error| {
        let _ = std::fs::remove_file(&temporary);
        format!(
            "failed to replace custom Windows tools file {}: {error}",
            path.display()
        )
    })
}

pub fn custom_windows_tools_path() -> Option<std::path::PathBuf> {
    if let Some(path) = std::env::var_os(CUSTOM_WINDOWS_TOOLS_PATH_ENV) {
        return Some(std::path::PathBuf::from(path));
    }
    std::env::var_os("LOCALAPPDATA").map(|base| {
        std::path::Path::new(&base)
            .join("WCleaner")
            .join("windows-tools-custom.json")
    })
}

#[derive(Clone, Debug, Eq, PartialEq, Serialize, Deserialize)]
pub struct WindowsToolProbeRecord {
    pub invocation: WindowsToolLaunchInvocation,
    pub launch_result: String,
    pub detail: String,
    pub process_id: Option<u32>,
    pub elevation_brokered: bool,
    pub repair_result: String,
}

fn matrix_repair_result(spec: &WindowsToolSpec, available: bool) -> &'static str {
    if !available {
        "not_evaluated_tool_unavailable"
    } else if spec.repair_capable {
        "not_evaluated_launch_is_not_repair_completion"
    } else {
        "not_applicable_no_repair_semantics"
    }
}

pub fn build_windows_tools_platform_matrix(
    host: &WindowsToolsHostPlatform,
    tools: &[WindowsToolStatus],
    probe_records: &[WindowsToolProbeRecord],
    generated_epoch_seconds: u64,
) -> serde_json::Value {
    let reference_tools = tools
        .iter()
        .filter(|tool| tool.spec.origin == WindowsToolOrigin::Builtin)
        .collect::<Vec<_>>();
    let custom_tools = tools
        .iter()
        .filter(|tool| tool.spec.origin == WindowsToolOrigin::Custom)
        .collect::<Vec<_>>();
    let tool_count = reference_tools.len();
    let available = reference_tools.iter().filter(|tool| tool.available).count();
    let requires_elevation = reference_tools
        .iter()
        .filter(|tool| tool.spec.requires_elevation)
        .count();
    let state_changing = reference_tools
        .iter()
        .filter(|tool| tool.spec.changes_system_state)
        .count();
    let probes_attempted = probe_records
        .iter()
        .filter(|record| {
            matches!(
                record.launch_result.as_str(),
                "process_start_succeeded" | "process_start_failed" | "elevated_helper_failed"
            )
        })
        .count();
    let probe_successes = probe_records
        .iter()
        .filter(|record| record.launch_result == "process_start_succeeded")
        .count();
    let probe_failures = probe_records
        .iter()
        .filter(|record| {
            matches!(
                record.launch_result.as_str(),
                "process_start_failed" | "elevated_helper_failed"
            )
        })
        .count();
    let probe_skipped = probe_records.len().saturating_sub(probes_attempted);

    let rows = reference_tools
        .iter()
        .map(|status| {
            let probe = probe_records
                .iter()
                .find(|record| record.invocation.tool_id == status.spec.id);
            let mut row = serde_json::to_value(status).unwrap_or_else(|_| serde_json::json!({}));
            if let Some(object) = row.as_object_mut() {
                object.insert(
                    "platform_result".into(),
                    serde_json::json!(if !status.available {
                        "disabled_unavailable"
                    } else if probe.is_some_and(|record| {
                        matches!(
                            record.launch_result.as_str(),
                            "process_start_succeeded"
                                | "process_start_failed"
                                | "elevated_helper_failed"
                        )
                    }) {
                        "available_launch_probed"
                    } else if probe.is_some() {
                        "available_probe_skipped"
                    } else {
                        "available_not_launched"
                    }),
                );
                if let Some(probe) = probe {
                    object.insert(
                        "probe_invocation".into(),
                        serde_json::json!(probe.invocation),
                    );
                    object.insert(
                        "launch_result".into(),
                        serde_json::json!(probe.launch_result),
                    );
                    object.insert("launch_detail".into(), serde_json::json!(probe.detail));
                    object.insert(
                        "launch_process_id".into(),
                        serde_json::json!(probe.process_id),
                    );
                    object.insert(
                        "elevation_brokered".into(),
                        serde_json::json!(probe.elevation_brokered),
                    );
                    object.insert(
                        "repair_result".into(),
                        serde_json::json!(probe.repair_result),
                    );
                } else {
                    object.insert(
                        "launch_result".into(),
                        serde_json::json!(if status.available {
                            "not_attempted"
                        } else {
                            "not_attempted_disabled_unavailable"
                        }),
                    );
                    object.insert(
                        "repair_result".into(),
                        serde_json::json!(matrix_repair_result(&status.spec, status.available)),
                    );
                }
            }
            row
        })
        .collect::<Vec<_>>();

    serde_json::json!({
        "schema_version": WINDOWS_TOOLS_MATRIX_SCHEMA_VERSION,
        "generated_epoch_seconds": generated_epoch_seconds,
        "platform": {
            "product_name": host.product_name,
            "major_version": host.major_version,
            "minor_version": host.minor_version,
            "build_number": host.build_number,
            "architecture": host.architecture,
            "process_architecture": host.process_architecture,
            "server": host.server,
            "reference_platform": host.reference_platform(),
            "reference_platform_detail": host.reference_platform_detail(),
        },
        "reference_matrix": {
            "source": "Revo Uninstaller Pro 5.5.6 online manual, Windows Tools section 5.3",
            "columns": REFERENCE_PLATFORM_COLUMNS.iter().map(|platform| {
                serde_json::json!({"id": platform, "label": platform.label()})
            }).collect::<Vec<_>>(),
            "scope_note": "the Windows 8 columns are documented as Pro; server columns newer than 2012 R2 are compatibility inferences unless separately evidenced"
        },
        "summary": {
            "tool_count": tool_count,
            "available": available,
            "unavailable": tool_count - available,
            "requires_elevation": requires_elevation,
            "state_changing": state_changing,
            "launch_probe_records": probe_records.len(),
            "launch_probes_attempted": probes_attempted,
            "launch_probe_successes": probe_successes,
            "launch_probe_failures": probe_failures,
            "launch_probe_skipped": probe_skipped,
            "repair_completions": 0,
            "custom_tool_count": custom_tools.len(),
        },
        "semantics": {
            "matrix_scope": "availability/configuration evidence plus only explicitly requested launch probes; default matrix generation launches no tools",
            "disabled_tools": "rows with available=false must be disabled in product UI rather than hidden or launched",
            "launch_vs_completion": "process start is only launch evidence and is never proof that scan, cleanup, repair, restoration, or a user-defined tool completed",
            "repair_completions": "this schema intentionally remains zero unless a future workflow validates and records a tool-specific completion result",
            "custom_tools": "host-local user-defined launcher inventory outside the reference matrix; exports can contain user paths and should be treated as machine-local evidence"
        },
        "tools": rows,
        "custom_tools": custom_tools,
    })
}
