#!/usr/bin/env python3
"""Validate installer authoring and build-script failure invariants."""

import re
import subprocess
import sys
import xml.etree.ElementTree as ET
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent
BUILD = ROOT / "installer" / "build.ps1"
CHECK_MSI = ROOT / "installer" / "check_msi.ps1"
LIFECYCLE_TEST = ROOT / "validation" / "installer" / "msi_lifecycle_test.ps1"
WXS = ROOT / "installer" / "wcleaner.wxs"
NS = {"wix": "http://wixtoolset.org/schemas/v4/wxs"}


def fail(message):
    print(f"error: {message}", file=sys.stderr)
    return 1


def require(condition, message):
    if not condition:
        raise ValueError(message)


def validate_powershell_syntax(path):
    if not path.is_file():
        raise ValueError(f"missing {path}")
    escaped = str(path).replace("'", "''")
    command = (
        "$errors=$null; $tokens=$null; "
        f"[System.Management.Automation.Language.Parser]::ParseFile('{escaped}', "
        "[ref]$tokens, [ref]$errors) | Out-Null; "
        "if ($errors.Count) { $errors | ForEach-Object { $_.ToString() }; exit 1 }"
    )
    result = subprocess.run(
        ["powershell", "-NoProfile", "-Command", command],
        text=True,
        stdout=subprocess.PIPE,
        stderr=subprocess.PIPE,
        check=False,
    )
    if result.returncode != 0:
        detail = (result.stdout + result.stderr).strip()
        raise ValueError(f"PowerShell syntax validation failed: {detail}")


def validate_build_script(text):
    required_fragments = [
        "param(",
        "[switch]$AllowUnsigned",
        "[string]$SignCertThumbprint",
        "[string]$TimestampUrl",
        "-SignCertThumbprint and -AllowUnsigned are contradictory",
        "-TimestampUrl is meaningful only with -SignCertThumbprint",
        r"if (Test-Path 'C:\dotnet\dotnet.exe')",
        "-Ctarget-feature=+crt-static",
        "function Assert-NativeSuccess",
        "if ($LASTEXITCODE -ne 0)",
        "cargo build --locked --release --target x86_64-pc-windows-msvc -p wcleaner-cli -p wcleaner-desktop -p wcleaner-elevated-worker",
        "Assert-NativeSuccess 'cargo build'",
        "Reparse points are generated-output links",
        r'[System.IO.Directory]::Delete("$PSScriptRoot\bin", $false)',
        r'Remove-Item "$PSScriptRoot\bin" -Recurse -Force -ErrorAction Stop',
        r"Copy-Item target\x86_64-pc-windows-msvc\release\wcleaner-cli.exe",
        r'Remove-Item "$PSScriptRoot\wcleaner.stamped.wxs" -ErrorAction SilentlyContinue',
        "-ErrorAction Stop",
        "function Assert-X64PortableExecutable",
        "Assert-X64PortableExecutable -Path $payload.FullName",
        "is not an x64 PE binary",
        "has no usable private key",
        "outside its validity period",
        "Where-Object { $_.Thumbprint -ieq $SignCertThumbprint }",
        "'/tr', $TimestampUrl, '/td', 'SHA256'",
        "explicit -AllowUnsigned consent",
        "no usable pinned code-signing certificate or signtool",
        r'Select-String -Path "$repo\Cargo.toml"',
        "is not a numeric three-part MSI version",
        "wix --version",
        "WiX 6.0.2 is required for a reproducible open-source-licensed build",
        "WiX 7+ carries a different commercial OSMF EULA",
        "Never let an artifact from an earlier build satisfy",
        r'Remove-Item $generated -Force -ErrorAction Stop',
        "wix build -arch x64",
        "Assert-NativeSuccess 'wix build'",
        "wix reported success but did not produce a non-empty wcleaner.msi",
        r'Remove-Item "$PSScriptRoot\wcleaner.msi" -Force -ErrorAction SilentlyContinue',
        "check_msi.ps1",
    ]
    for fragment in required_fragments:
        require(fragment in text, f"installer build script missing invariant: {fragment}")
    require(
        len(re.findall(r"Assert-NativeSuccess", text)) >= 3,
        "native-command success assertions are incomplete",
    )


def validate_check_msi_script(text):
    required_fragments = [
        "Read-only structural validation",
        "WindowsInstaller.Installer",
        "OpenDatabase",
        "SELECT `Property`, `Value` FROM `Property`",
        "UpgradeCode changed unexpectedly",
        "SELECT `Name` FROM `Icon`",
        "$properties['ARPPRODUCTICON'] -eq 'WCleaner.ico'",
        "ProductVersion",
        "completion custom action type is not deferred/system/non-vital type 3154",
        "completion custom action must not run during uninstall",
        "shell-integration removal custom action type is not deferred/user/non-vital type 1106",
        "shell-integration removal must run only on direct full uninstall, not major upgrade",
        "shell-integration removal must run before payload files are removed",
        "SELECT `File`, `FileName`, `FileSize` FROM `File`",
        "wcleaner-cli.exe",
        "wcleaner-desktop.exe",
        "wcleaner-elevated-worker.exe",
        "installer MSI database authoring ok",
    ]
    for fragment in required_fragments:
        require(fragment in text, f"MSI database validation script missing invariant: {fragment}")


def validate_lifecycle_harness(text):
    required_fragments = [
        "-ConfirmDisposableVM",
        "-PlanOnly",
        "real MSI lifecycle validation requires -ConfirmDisposableVM inside a disposable Windows VM",
        "refusing to test over non-pristine state",
        "Start Menu directory already exists",
        "installed marker already exists",
        "WCleaner processes are already running",
        "WCleaner ProgramData state already exists",
        "WCleaner user settings state already exists",
        "WCleaner shell-integration verbs already exist",
        "create valid synthetic settings",
        "settings hash changed during upgrade",
        "settings hash changed during repair",
        "settings hash changed during uninstall",
        "sentinelCreated = $false",
        "settingsCreated = $false",
        "sentinelCreated -and (Test-Path $sentinelPath)",
        "settingsCreated -and (Test-Path $settingsPath)",
        "Get-AuthenticodeSignature -FilePath",
        "function Invoke-MsiExec",
        "function Get-WCleanerRegistration",
        "function Assert-InstalledVersion",
        "function Assert-RealHiveBackupRetention",
        "function Assert-StartMenuShortcut",
        "function Assert-ShellIntegrationAbsent",
        "function Assert-ShellIntegrationPresent",
        "function Assert-ShellVerbRegistryShape",
        "$KeyPath.Substring('HKCU:\\'.Length)",
        "foreach ($keyPath in Get-ShellVerbRegistryPaths)",
        "shell verb command subkey does not contain exactly one default command value",
        "uninstall forced-scan --path",
        "trace monitor-installer --installer",
        "shell-integration register --approve",
        "shell-integration unregister --approve",
        "register shell integration",
        "Start Menu shortcut target is",
        "Start Menu shortcut working directory is",
        "TrimEnd('\\')",
        "create real registry-hive backup",
        "backup create-hives --operation-id installer-lifecycle-retention --hive HKCU",
        "registry-hive backup payload hash mismatch",
        "real registry-hive backup cleanup failed",
        "settings_sha256 = $settingsHash",
        "settings_roundtrip_after_install",
        "settings_roundtrip_after_upgrade",
        "settings_roundtrip_after_repair",
        "shell_integration_registration_verified",
        "shell_integration_upgrade_preserved",
        "shell_integration_repair_preserved",
        "shell_integration_absent_after_uninstall",
        "hive_backup_id = $hiveBackupId",
        "hive_backup_manifest_sha256 = $hiveBackupManifestHash",
        "hive_backup_artifact_count = $hiveBackupArtifactCount",
        "install older MSI",
        "upgrade to newer MSI",
        "repair newer installation",
        "uninstall newer MSI",
        "backup-retention sentinel hash changed during uninstall",
        "WCleaner processes survived uninstall",
        "cleanup uninstall succeeded",
        "schema = 3",
        "System.Text.UTF8Encoding($false)",
    ]
    for fragment in required_fragments:
        require(fragment in text, f"MSI lifecycle harness missing invariant: {fragment}")

    report_check = text.find("report path must not be inside product install or data directories")
    report_create = text.find("New-Item -ItemType Directory -Force -Path $reportDir")
    require(report_check != -1 and report_create != -1, "MSI lifecycle report-path guard or creation is missing")
    require(report_check < report_create, "MSI lifecycle report paths must be rejected before report directories are created")

    step_order = [
        "Invoke-Step 'validate inputs and MSI database authoring'",
        "Invoke-Step 'preflight clean disposable state'",
        "Invoke-Step 'create synthetic backup-retention sentinel'",
        "Invoke-Step 'create valid synthetic settings'",
        "Invoke-Step 'install older MSI'",
        "Invoke-Step 'verify older installation'",
        "Invoke-Step 'register shell integration'",
        "Invoke-Step 'create real registry-hive backup'",
        "Invoke-Step 'upgrade to newer MSI'",
        "Invoke-Step 'verify upgraded installation and retention'",
        "Invoke-Step 'repair newer installation'",
        "Invoke-Step 'verify repaired installation'",
        "Invoke-Step 'uninstall newer MSI'",
        "Invoke-Step 'verify removal, retention, and no orphan process'",
    ]
    positions = []
    for step in step_order:
        position = text.find(step)
        require(position != -1, f"MSI lifecycle harness missing ordered step: {step}")
        positions.append(position)
    require(positions == sorted(positions), "MSI lifecycle harness steps are out of order")

    preflight = text[positions[1]:positions[2]]
    require("if (Test-Path $sentinelPath)" in preflight, "MSI lifecycle preflight must reject any pre-existing sentinel regardless of ownership")
    require("$sentinelCreated" not in preflight, "MSI lifecycle preflight must not use creation ownership to ignore pre-existing state")
    require("if (Test-Path $settingsDir)" in preflight, "MSI lifecycle preflight must reject pre-existing settings state")
    require("$settingsCreated" not in preflight, "MSI lifecycle preflight must not use creation ownership to ignore settings state")
    require("if (Test-AnyWCleanerShellVerb)" in preflight, "MSI lifecycle preflight must reject pre-existing shell verbs")
    require("$shellIntegrationRegistered" not in preflight, "MSI lifecycle preflight must not use registration ownership to ignore shell state")

    cleanup = text[text.rindex("} finally {"):]
    require("if ($sentinelCreated -and (Test-Path $sentinelPath))" in cleanup, "MSI lifecycle sentinel cleanup must be ownership-gated")
    require("if ($settingsCreated -and (Test-Path $settingsPath))" in cleanup, "MSI lifecycle settings cleanup must be ownership-gated")
    require("if ($hiveBackupCreated -and $hiveBackupId -match" in cleanup, "MSI lifecycle hive cleanup must be ownership-gated")
    require("if ($shellIntegrationRegistered -and (Test-AnyWCleanerShellVerb))" in cleanup, "MSI lifecycle shell cleanup must be registration-gated")


def validate_wxs(path):
    tree = ET.parse(path)
    root = tree.getroot()
    package = root.find("wix:Package", NS)
    require(package is not None, "WiX package element missing")
    require(package.get("Name") == "WCleaner", "WiX package name changed")
    require(package.get("Version") == "0.1.0", "WiX placeholder Version must remain stampable as 0.1.0")
    require(package.get("Scope") == "perMachine", "WiX package must remain per-machine")
    require(
        package.get("UpgradeCode") == "A7E3C9F1-4B2D-4E5A-9C6F-1D8B3A5E7F20",
        "UpgradeCode changed; an upgrade could leave two installed products",
    )
    media = package.findall("wix:MediaTemplate", NS)
    require(len(media) == 1 and media[0].get("EmbedCab") == "yes", "setup must embed its cabinet")
    require(
        package.find("wix:Icon[@Id='WCleaner.ico'][@SourceFile='WCleaner.ico']", NS) is not None
        and package.find("wix:Property[@Id='ARPPRODUCTICON'][@Value='WCleaner.ico']", NS) is not None,
        "Installed Apps must use the bundled WCleaner icon",
    )
    upgrade = package.find("wix:MajorUpgrade", NS)
    require(upgrade is not None, "MajorUpgrade element missing")
    require(
        upgrade.get("AllowDowngrades", "no") == "no"
        and upgrade.get("AllowSameVersionUpgrades", "no") == "no"
        and upgrade.get("DowngradeErrorMessage"),
        "MajorUpgrade must reject downgrades and same-version replacement",
    )
    require(
        package.find("wix:StandardDirectory[@Id='ProgramFiles64Folder']/wix:Directory[@Id='INSTALLFOLDER'][@Name='WCleaner']", NS) is not None,
        "binary install directory must be under 64-bit Program Files",
    )
    require(
        package.find("wix:StandardDirectory[@Id='ProgramMenuFolder']/wix:Directory[@Id='ApplicationProgramsFolder'][@Name='WCleaner']", NS) is not None,
        "shortcut directory must be the WCleaner Start Menu folder",
    )
    groups = [node.get("Id") for node in package.findall("wix:Feature[@Id='Main']/wix:ComponentGroupRef", NS)]
    require(sorted(groups, key=str) == ["Binaries", "Shortcuts"], "main feature must include binaries and shortcuts exactly once")
    require(
        len(root.findall(".//wix:CustomAction", NS)) == 2,
        "unexpected custom action count",
    )

    completion = root.find(".//wix:CustomAction[@Id='CompleteUpdateJournal']", NS)
    require(completion is not None, "update completion custom action missing")
    require(completion.get("FileRef") == "CliFile", "completion action must invoke installed CLI")
    require(completion.get("ExeCommand") == "update complete", "completion action must run update complete")
    require(completion.get("Execute") == "deferred", "completion action must be deferred")
    require(completion.get("Impersonate") == "no", "completion action must run as SYSTEM")
    require(completion.get("Return") == "ignore", "completion action must remain non-vital")

    sequenced_actions = root.findall(".//wix:InstallExecuteSequence/wix:Custom", NS)
    require(
        sorted(node.get("Action") for node in sequenced_actions) == ["CompleteUpdateJournal", "UninstallShellIntegration"],
        "install execute sequence must contain exactly the completion and shell-removal actions once each",
    )

    shell = root.find(".//wix:CustomAction[@Id='UninstallShellIntegration']", NS)
    require(shell is not None, "shell-integration removal custom action missing")
    require(shell.get("FileRef") == "CliFile", "shell-integration removal action must invoke installed CLI")
    require(
        shell.get("ExeCommand") == "shell-integration unregister --approve",
        "shell-integration removal action must unregister exactly the product verbs",
    )
    require(shell.get("Execute") == "deferred", "shell-integration removal action must be deferred")
    require(shell.get("Impersonate") == "yes", "shell-integration removal action must use the uninstalling user's HKCU")
    require(shell.get("Return") == "ignore", "shell-integration removal action must not roll back uninstall")

    sequence = root.find(".//wix:InstallExecuteSequence/wix:Custom[@Action='CompleteUpdateJournal']", NS)
    require(sequence is not None, "completion action is not sequenced")
    require(sequence.get("Before") == "InstallFinalize", "completion action must run before InstallFinalize")
    require(sequence.get("Condition") == "NOT REMOVE", "completion action must not run during uninstall")

    shell_sequence = root.find(".//wix:InstallExecuteSequence/wix:Custom[@Action='UninstallShellIntegration']", NS)
    require(shell_sequence is not None, "shell-integration removal action is not sequenced")
    require(shell_sequence.get("Before") == "RemoveFiles", "shell-integration removal must run before payload files are removed")
    require(
        shell_sequence.get("Condition") == 'REMOVE="ALL" AND NOT UPGRADINGPRODUCTCODE',
        "shell-integration removal must run only on direct full uninstall, not major upgrade",
    )

    # Check identity and ownership, not just an unordered source set: the
    # completion action references CliFile and repair relies on fixed key paths.
    expected_guids = {
        "CliExe": "B1A2C3D4-E5F6-4A5B-8C9D-0E1F2A3B4C01",
        "DesktopExe": "B1A2C3D4-E5F6-4A5B-8C9D-0E1F2A3B4C02",
        "WorkerExe": "B1A2C3D4-E5F6-4A5B-8C9D-0E1F2A3B4C03",
        "StartMenuShortcut": "B1A2C3D4-E5F6-4A5B-8C9D-0E1F2A3B4C04",
    }
    components = root.findall(".//wix:Component", NS)
    require(
        len(components) == len(expected_guids)
        and {node.get("Id"): node.get("Guid") for node in components} == expected_guids,
        "component identities must remain unique and stable for repair and removal",
    )
    binaries = root.find(".//wix:ComponentGroup[@Id='Binaries']", NS)
    require(binaries is not None and binaries.get("Directory") == "INSTALLFOLDER", "binary group is misplaced")
    payloads = {
        "CliExe": ("CliFile", r"bin\wcleaner-cli.exe"),
        "DesktopExe": ("DesktopFile", r"bin\wcleaner-desktop.exe"),
        "WorkerExe": ("WorkerFile", r"bin\wcleaner-elevated-worker.exe"),
    }
    require(len(root.findall(".//wix:File", NS)) == len(payloads), "unexpected installer payload count")
    for component_id, (file_id, source) in payloads.items():
        component = binaries.find(f"wix:Component[@Id='{component_id}']", NS)
        require(
            component is not None and component.get("Directory", "INSTALLFOLDER") == "INSTALLFOLDER"
            and component.get("Permanent", "no") == "no",
            f"{component_id} must be removable under INSTALLFOLDER",
        )
        file = component.find(f"wix:File[@Id='{file_id}']", NS)
        require(
            file is not None and file.get("Source") == source and file.get("KeyPath") == "yes",
            f"{file_id} must remain the component key path for {source}",
        )

    menu = root.find(".//wix:ComponentGroup[@Id='Shortcuts'][@Directory='ApplicationProgramsFolder']/wix:Component[@Id='StartMenuShortcut']", NS)
    require(
        menu is not None and menu.get("Permanent", "no") == "no"
        and menu.get("Directory", "ApplicationProgramsFolder") == "ApplicationProgramsFolder",
        "Start Menu component must be removable and scoped to WCleaner",
    )
    registry = root.findall(".//wix:RegistryValue", NS)
    require(
        len(registry) == 1 and menu.find("wix:RegistryValue", NS) is registry[0]
        and registry[0].attrib == {
            "Root": "HKLM", "Key": r"Software\WCleaner", "Name": "installed",
            "Type": "integer", "Value": "1", "KeyPath": "yes",
        }
        and not root.findall(".//wix:RegistryKey", NS),
        "the only registry entry must be the WCleaner shortcut's HKLM installed key path",
    )
    shortcut = menu.find("wix:Shortcut[@Id='WCleanerStartMenu']", NS)
    require(
        shortcut is not None and shortcut.get("Target") == r"[INSTALLFOLDER]wcleaner-desktop.exe"
        and shortcut.get("WorkingDirectory") == "INSTALLFOLDER"
        and not shortcut.get("Icon") and not shortcut.get("IconIndex"),
        "Start Menu shortcut must launch the desktop from INSTALLFOLDER",
    )
    # Uninstall owns the installed components and empty menu folder, never
    # arbitrary profile files. Explicit data removal is a separate operation.
    removals = root.findall(".//wix:RemoveFolder", NS)
    require(
        len(removals) == 1 and menu.find("wix:RemoveFolder", NS) is removals[0]
        and removals[0].get("Directory") == "ApplicationProgramsFolder"
        and removals[0].get("On") == "uninstall" and not removals[0].get("Property"),
        "uninstall may only remove the WCleaner Start Menu folder",
    )
    require(
        not any(node.tag.split("}")[-1] in {"RemoveFile", "RemoveFolderEx", "RemoveRegistryKey", "RemoveRegistryValue"} for node in root.iter()),
        "broad file or registry removal is not part of default uninstall",
    )


def main():
    try:
        validate_powershell_syntax(BUILD)
        validate_powershell_syntax(CHECK_MSI)
        validate_powershell_syntax(LIFECYCLE_TEST)
        validate_build_script(BUILD.read_text(encoding="utf-8"))
        validate_check_msi_script(CHECK_MSI.read_text(encoding="utf-8"))
        validate_lifecycle_harness(LIFECYCLE_TEST.read_text(encoding="utf-8"))
        validate_wxs(WXS)
    except (OSError, ValueError, ET.ParseError) as error:
        return fail(str(error))
    print("installer authoring invariants ok")
    return 0


if __name__ == "__main__":
    sys.exit(main())
