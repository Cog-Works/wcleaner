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
        r"if (Test-Path 'C:\dotnet\dotnet.exe')",
        "function Assert-NativeSuccess",
        "if ($LASTEXITCODE -ne 0)",
        "cargo build --release --target x86_64-pc-windows-msvc -p wcleaner-cli -p wcleaner-desktop -p wcleaner-elevated-worker",
        "Assert-NativeSuccess 'cargo build'",
        r"Copy-Item target\x86_64-pc-windows-msvc\release\wcleaner-cli.exe",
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
        "wix build -arch x64",
        "Assert-NativeSuccess 'wix build'",
        "wix reported success but did not produce a non-empty wcleaner.msi",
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
        "ProductVersion",
        "completion custom action type is not deferred/system/non-vital type 3154",
        "completion custom action must not run during uninstall",
        "SELECT `File`, `FileName`, `FileSize` FROM `File`",
        "wcleaner-cli.exe",
        "wcleaner-desktop.exe",
        "wcleaner-elevated-worker.exe",
        "installer MSI database authoring ok",
    ]
    for fragment in required_fragments:
        require(fragment in text, f"MSI database validation script missing invariant: {fragment}")


def validate_wxs(path):
    tree = ET.parse(path)
    root = tree.getroot()
    package = root.find("wix:Package", NS)
    require(package is not None, "WiX package element missing")
    require(package.get("Name") == "WCleaner", "WiX package name changed")
    require(package.get("Version") == "0.1.0", "WiX placeholder Version must remain stampable as 0.1.0")
    require(package.get("Scope") == "perMachine", "WiX package must remain per-machine")
    require(package.find("wix:MajorUpgrade", NS) is not None, "MajorUpgrade element missing")

    completion = root.find(".//wix:CustomAction[@Id='CompleteUpdateJournal']", NS)
    require(completion is not None, "update completion custom action missing")
    require(completion.get("FileRef") == "CliFile", "completion action must invoke installed CLI")
    require(completion.get("ExeCommand") == "update complete", "completion action must run update complete")
    require(completion.get("Execute") == "deferred", "completion action must be deferred")
    require(completion.get("Impersonate") == "no", "completion action must run as SYSTEM")
    require(completion.get("Return") == "ignore", "completion action must remain non-vital")

    sequence = root.find(".//wix:InstallExecuteSequence/wix:Custom[@Action='CompleteUpdateJournal']", NS)
    require(sequence is not None, "completion action is not sequenced")
    require(sequence.get("Before") == "InstallFinalize", "completion action must run before InstallFinalize")
    require(sequence.get("Condition") == "NOT REMOVE", "completion action must not run during uninstall")

    sources = {
        node.get("Source")
        for node in root.findall(".//wix:ComponentGroup[@Id='Binaries']/wix:Component/wix:File", NS)
    }
    require(
        sources == {r"bin\wcleaner-cli.exe", r"bin\wcleaner-desktop.exe", r"bin\wcleaner-elevated-worker.exe"},
        f"installer payload file set changed unexpectedly: {sorted(sources)}",
    )
    require(
        root.find(".//wix:Shortcut[@Id='WCleanerStartMenu']", NS) is not None,
        "Start Menu shortcut authoring missing",
    )


def main():
    try:
        validate_powershell_syntax(BUILD)
        validate_powershell_syntax(CHECK_MSI)
        validate_build_script(BUILD.read_text(encoding="utf-8"))
        validate_check_msi_script(CHECK_MSI.read_text(encoding="utf-8"))
        validate_wxs(WXS)
    except (OSError, ValueError, ET.ParseError) as error:
        return fail(str(error))
    print("installer authoring invariants ok")
    return 0


if __name__ == "__main__":
    sys.exit(main())
