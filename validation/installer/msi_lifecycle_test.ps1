# Guarded WCleaner MSI lifecycle validation harness.
# Runs real install/upgrade/repair/uninstall operations. Use only inside a
# disposable Windows VM with synthetic data, and only with -ConfirmDisposableVM.
param(
    [Parameter(Mandatory=$true)][string]$OlderMsi,
    [Parameter(Mandatory=$true)][string]$NewerMsi,
    [Parameter(Mandatory=$true)][string]$OlderVersion,
    [Parameter(Mandatory=$true)][string]$NewerVersion,
    [string]$ReportPath = "$env:TEMP\wcleaner-msi-lifecycle-report.json",
    [switch]$ConfirmDisposableVM,
    [switch]$PlanOnly
)

$ErrorActionPreference = 'Stop'

function Invoke-MsiExec {
    param(
        [Parameter(Mandatory=$true)][string]$Operation,
        [Parameter(Mandatory=$true)][string]$MsiPath,
        [Parameter(Mandatory=$true)][string]$LogPath
    )
    $arguments = "$Operation `"$MsiPath`" /qn /norestart /l*v `"$LogPath`""
    $process = Start-Process -FilePath "$env:windir\System32\msiexec.exe" -ArgumentList $arguments -Wait -PassThru
    if ($process.ExitCode -ne 0) {
        throw "msiexec $Operation failed with exit code $($process.ExitCode); log: $LogPath"
    }
    return $process.ExitCode
}

function Get-WCleanerRegistration {
    $roots = @(
        'HKLM:\SOFTWARE\Microsoft\Windows\CurrentVersion\Uninstall',
        'HKLM:\SOFTWARE\WOW6432Node\CurrentVersion\Uninstall'
    )
    $entries = foreach ($root in $roots) {
        Get-ChildItem $root -ErrorAction SilentlyContinue |
            Get-ItemProperty -ErrorAction SilentlyContinue |
            Where-Object { $_.DisplayName -eq 'WCleaner' }
    }
    return @($entries)
}

function Assert-PayloadLayout {
    param([Parameter(Mandatory=$true)][string]$InstallDir)
    if (-not (Test-Path $InstallDir -PathType Container)) {
        throw "install directory is missing: $InstallDir"
    }
    $names = @(Get-ChildItem $InstallDir -File | Sort-Object Name | Select-Object -ExpandProperty Name)
    $expected = 'wcleaner-cli.exe|wcleaner-desktop.exe|wcleaner-elevated-worker.exe'
    if (($names -join '|') -ne $expected) {
        throw "unexpected installed payload layout: $($names -join ', ')"
    }
}

function Assert-InstalledVersion {
    param(
        [Parameter(Mandatory=$true)][string]$InstallDir,
        [Parameter(Mandatory=$true)][string]$ExpectedVersion
    )
    Assert-PayloadLayout -InstallDir $InstallDir
    $cli = Join-Path $InstallDir 'wcleaner-cli.exe'
    $output = (& $cli --version 2>&1 | Out-String).Trim()
    if ($LASTEXITCODE -ne 0) {
        throw "installed CLI --version failed with exit code ${LASTEXITCODE}: $output"
    }
    if ($output -ne "wcleaner-cli $ExpectedVersion") {
        throw "installed CLI version is '$output', expected 'wcleaner-cli $ExpectedVersion'"
    }
    return $output
}

function Assert-StartMenuShortcut {
    param(
        [Parameter(Mandatory=$true)][string]$MenuDir,
        [Parameter(Mandatory=$true)][string]$InstallDir
    )
    $shortcutPath = Join-Path $MenuDir 'WCleaner.lnk'
    if (-not (Test-Path $shortcutPath -PathType Leaf)) {
        throw "Start Menu shortcut is missing: $shortcutPath"
    }
    $shell = New-Object -ComObject WScript.Shell
    try {
        $shortcut = $shell.CreateShortcut($shortcutPath)
        $expectedTarget = Join-Path $InstallDir 'wcleaner-desktop.exe'
        if ([string]$shortcut.TargetPath -ine $expectedTarget) {
            throw "Start Menu shortcut target is '$($shortcut.TargetPath)', expected '$expectedTarget'"
        }
        $expectedWorkingDirectory = $InstallDir.TrimEnd('\')
        $actualWorkingDirectory = ([string]$shortcut.WorkingDirectory).TrimEnd('\')
        if ($actualWorkingDirectory -ine $expectedWorkingDirectory) {
            throw "Start Menu shortcut working directory is '$($shortcut.WorkingDirectory)', expected '$InstallDir'"
        }
    } finally {
        [void][System.Runtime.InteropServices.Marshal]::ReleaseComObject($shell)
    }
    return "shortcut=$shortcutPath"
}

function Assert-Registration {
    param(
        [Parameter(Mandatory=$true)][string]$ExpectedVersion,
        [Parameter(Mandatory=$true)][int]$ExpectedCount
    )
    $entries = Get-WCleanerRegistration
    if ($entries.Count -ne $ExpectedCount) {
        throw "registered WCleaner product count is $($entries.Count), expected $ExpectedCount"
    }
    if ($ExpectedCount -gt 0) {
        $versions = @($entries | Select-Object -ExpandProperty DisplayVersion -ErrorAction SilentlyContinue)
        if ($versions.Count -ne 1 -or $versions[0] -ne $ExpectedVersion) {
            throw "registered WCleaner versions are $($versions -join ', '), expected exactly $ExpectedVersion"
        }
    }
    return @($entries | ForEach-Object { [ordered]@{ version = $_.DisplayVersion; product_code = $_.PSChildName } })
}

function Add-Step {
    param(
        [Parameter(Mandatory=$true)][string]$Name,
        [Parameter(Mandatory=$true)][string]$Status,
        [string]$Details = ''
    )
    $script:Steps.Add([ordered]@{
        name = $Name
        status = $Status
        details = $Details
    }) | Out-Null
}

function Invoke-Step {
    param(
        [Parameter(Mandatory=$true)][string]$Name,
        [Parameter(Mandatory=$true)][scriptblock]$Body
    )
    try {
        $details = & $Body
        if ($null -eq $details) { $details = '' }
        Add-Step -Name $Name -Status 'pass' -Details ([string]$details)
    } catch {
        Add-Step -Name $Name -Status 'fail' -Details $_.Exception.Message
        throw
    }
}

function File-Hash {
    param([Parameter(Mandatory=$true)][string]$Path)
    return (Get-FileHash -Algorithm SHA256 -Path $Path).Hash.ToLowerInvariant()
}

function Signature-Summary {
    param([Parameter(Mandatory=$true)][string]$Path)
    $signature = Get-AuthenticodeSignature -FilePath $Path
    $certificate = $signature.SignerCertificate
    return [ordered]@{
        status = [string]$signature.Status
        status_message = [string]$signature.StatusMessage
        signer_thumbprint = if ($certificate) { $certificate.Thumbprint } else { '' }
        signer_subject = if ($certificate) { $certificate.Subject } else { '' }
    }
}


function Assert-RealHiveBackupRetention {
    param(
        [Parameter(Mandatory=$true)][string]$VaultDir,
        [Parameter(Mandatory=$true)][string]$BackupId,
        [Parameter(Mandatory=$true)][string]$ExpectedManifestHash
    )
    $root = Join-Path $VaultDir "registry-hive-backups\$BackupId"
    $manifestPath = Join-Path $root 'manifest.json'
    if (-not (Test-Path $manifestPath -PathType Leaf)) {
        throw "registry-hive backup manifest is missing: $manifestPath"
    }
    if ((File-Hash $manifestPath) -ne $ExpectedManifestHash) {
        throw "registry-hive backup manifest hash changed: $manifestPath"
    }
    $manifest = (Get-Content -Raw -Path $manifestPath | ConvertFrom-Json)
    if ($manifest.backup_id -ne $BackupId) {
        throw "registry-hive backup manifest ID mismatch: $($manifest.backup_id), expected $BackupId"
    }
    $artifacts = @($manifest.hives)
    if ($artifacts.Count -eq 0) {
        throw 'registry-hive backup manifest has no payload artifacts'
    }
    foreach ($artifact in $artifacts) {
        $payloadPath = Join-Path $root ([string]$artifact.relative_file)
        if (-not (Test-Path $payloadPath -PathType Leaf)) {
            throw "registry-hive backup payload is missing: $payloadPath"
        }
        $actualHash = File-Hash $payloadPath
        if ($actualHash -ne ([string]$artifact.sha256).ToLowerInvariant()) {
            throw "registry-hive backup payload hash mismatch: $payloadPath"
        }
    }
    return $artifacts.Count
}

function Invoke-CliJson {
    param(
        [Parameter(Mandatory=$true)][string]$CliPath,
        [Parameter(Mandatory=$true)][string]$ArgumentList,
        [Parameter(Mandatory=$true)][string]$LogPrefix,
        [Parameter(Mandatory=$true)][string]$LogDir
    )
    $stdoutPath = Join-Path $LogDir "$LogPrefix.stdout.log"
    $stderrPath = Join-Path $LogDir "$LogPrefix.stderr.log"
    $process = Start-Process -FilePath $CliPath `
        -ArgumentList $ArgumentList -Wait -PassThru -NoNewWindow `
        -RedirectStandardOutput $stdoutPath -RedirectStandardError $stderrPath
    $stdout = ''
    if (Test-Path $stdoutPath) {
        $stdoutContent = Get-Content -Raw -Path $stdoutPath
        if ($null -ne $stdoutContent) { $stdout = $stdoutContent.Trim() }
    }
    if ($process.ExitCode -ne 0) {
        $stderr = ''
        if (Test-Path $stderrPath) {
            $stderrContent = Get-Content -Raw -Path $stderrPath
            if ($null -ne $stderrContent) { $stderr = $stderrContent.Trim() }
        }
        throw "wcleaner-cli $ArgumentList failed with exit code $($process.ExitCode): $stderr $stdout"
    }
    if (-not $stdout) {
        throw "wcleaner-cli $ArgumentList produced no JSON output"
    }
    try {
        return ($stdout | ConvertFrom-Json)
    } catch {
        throw "wcleaner-cli $ArgumentList produced malformed JSON: $($_.Exception.Message)"
    }
}

function Get-ShellVerbRegistryPaths {
    return @(
        'HKCU:\Software\Classes\*\shell\WCleaner.ForcedScan',
        'HKCU:\Software\Classes\Directory\shell\WCleaner.ForcedScan',
        'HKCU:\Software\Classes\exefile\shell\WCleaner.MonitorInstaller'
    )
}

function Test-AnyWCleanerShellVerb {
    foreach ($keyPath in Get-ShellVerbRegistryPaths) {
        if (Test-Path -LiteralPath $keyPath) {
            return $true
        }
    }
    return $false
}

function Assert-ShellIntegrationAbsent {
    foreach ($keyPath in Get-ShellVerbRegistryPaths) {
        if (Test-Path -LiteralPath $keyPath) {
            throw "WCleaner shell verb survived uninstall: $keyPath"
        }
    }
    return $true
}

function Assert-ShellVerbRegistryShape {
    param(
        [Parameter(Mandatory=$true)][string]$KeyPath,
        [Parameter(Mandatory=$true)][string]$CliPath
    )
    if (-not $KeyPath.StartsWith('HKCU:\')) {
        throw "internal shell-validation path error: $KeyPath"
    }
    $relative = $KeyPath.Substring('HKCU:\'.Length)
    $key = [Microsoft.Win32.Registry]::CurrentUser.OpenSubKey($relative, $false)
    if ($null -eq $key) {
        throw "shell verb registry key is missing: $KeyPath"
    }
    $commandKey = $null
    try {
        $valueNames = @($key.GetValueNames())
        if ($valueNames.Count -ne 2 -or
            $valueNames -notcontains 'MUIVerb' -or
            $valueNames -notcontains 'Icon') {
            throw "shell verb key does not contain exactly MUIVerb and Icon values: $KeyPath"
        }
        $subKeyNames = @($key.GetSubKeyNames())
        if ($subKeyNames.Count -ne 1 -or $subKeyNames[0] -ine 'command') {
            throw "shell verb key does not contain exactly one command subkey: $KeyPath"
        }
        $commandKey = $key.OpenSubKey($subKeyNames[0], $false)
        if ($null -eq $commandKey) {
            throw "shell verb command subkey is missing: $KeyPath"
        }
        if (@($commandKey.GetSubKeyNames()).Count -ne 0) {
            throw "shell verb command subkey contains unexpected nested keys: $KeyPath"
        }
        $commandValueNames = @($commandKey.GetValueNames())
        if ($commandValueNames.Count -ne 1 -or $commandValueNames[0] -ne '') {
            throw "shell verb command subkey does not contain exactly one default command value: $KeyPath"
        }

        $isForcedScan = $KeyPath.EndsWith('WCleaner.ForcedScan')
        $isMonitorInstaller = $KeyPath.EndsWith('WCleaner.MonitorInstaller')
        if ($isForcedScan) {
            $expectedVerb = 'Analyze with WCleaner'
            $expectedCommand = '"' + $CliPath + '" uninstall forced-scan --path "%1"'
        } elseif ($isMonitorInstaller) {
            $expectedVerb = 'Monitor installation with WCleaner'
            $expectedCommand = '"' + $CliPath + '" trace monitor-installer --installer "%1"'
        } else {
            throw "internal shell-validation verb error: $KeyPath"
        }
        $expectedIcon = '"' + $CliPath + '",0'
        $actualVerb = [string]$key.GetValue('MUIVerb', '')
        $actualIcon = [string]$key.GetValue('Icon', '')
        $commandObject = $commandKey.GetValue('', $null)
        if ($null -eq $commandObject) {
            throw "shell verb default command value is missing: $KeyPath"
        }
        $actualCommand = [string]$commandObject
        if ($actualVerb -ine $expectedVerb) {
            throw "shell verb MUIVerb is '$actualVerb', expected '$expectedVerb': $KeyPath"
        }
        if ($actualIcon -ine $expectedIcon) {
            throw "shell verb Icon is '$actualIcon', expected '$expectedIcon': $KeyPath"
        }
        if ($actualCommand -ine $expectedCommand) {
            throw "shell verb command is '$actualCommand', expected '$expectedCommand': $KeyPath"
        }
    } finally {
        if ($null -ne $commandKey) {
            $commandKey.Close()
        }
        $key.Close()
    }
    return $true
}

function Assert-ShellIntegrationPresent {
    param(
        [Parameter(Mandatory=$true)][string]$CliPath,
        [Parameter(Mandatory=$true)][string]$LogPrefix,
        [Parameter(Mandatory=$true)][string]$LogDir
    )
    $status = Invoke-CliJson -CliPath $CliPath -ArgumentList 'shell-integration status' -LogPrefix $LogPrefix -LogDir $LogDir
    $verbs = @($status.verbs)
    if ($verbs.Count -ne 3) {
        throw "shell-integration status returned $($verbs.Count) verbs, expected 3"
    }
    $expected = @(
        'HKCU\Software\Classes\*\shell\WCleaner.ForcedScan',
        'HKCU\Software\Classes\Directory\shell\WCleaner.ForcedScan',
        'HKCU\Software\Classes\exefile\shell\WCleaner.MonitorInstaller'
    )
    $actual = @($verbs | Select-Object -ExpandProperty verb_key_path)
    foreach ($keyPath in $expected) {
        if ($actual -notcontains $keyPath) {
            throw "shell-integration status is missing expected verb $keyPath"
        }
    }
    foreach ($verb in $verbs) {
        if (-not $verb.present -or -not $verb.owned_by_wcleaner -or -not $verb.matches_current_exe) {
            throw "shell verb is not present, WCleaner-owned, and matched to the installed CLI: $($verb.verb_key_path)"
        }
    }
    foreach ($keyPath in Get-ShellVerbRegistryPaths) {
        Assert-ShellVerbRegistryShape -KeyPath $keyPath -CliPath $CliPath | Out-Null
    }
    return $verbs.Count
}

function Assert-SettingsRoundTrip {
    param(
        [Parameter(Mandatory=$true)][string]$SettingsPath,
        [Parameter(Mandatory=$true)][string]$ExpectedHash,
        [Parameter(Mandatory=$true)][string]$CliPath,
        [Parameter(Mandatory=$true)][string]$LogPrefix,
        [Parameter(Mandatory=$true)][string]$LogDir
    )
    if (-not (Test-Path -LiteralPath $SettingsPath -PathType Leaf)) {
        throw "settings round-trip fixture is missing: $SettingsPath"
    }
    if ((File-Hash $SettingsPath) -ne $ExpectedHash) {
        throw "settings round-trip fixture hash changed: $SettingsPath"
    }
    $settings = Invoke-CliJson -CliPath $CliPath -ArgumentList 'settings show' -LogPrefix $LogPrefix -LogDir $LogDir
    $hidden = @($settings.hidden_modules)
    if ($settings.schema_version -ne 1 -or
        $settings.theme -ne 'dark' -or
        [double]($settings.font_scale) -ne 1.25 -or
        $settings.language -ne 'en' -or
        $settings.start_module -ne 'junk-files' -or
        $settings.picker_compact -ne $true -or
        $hidden.Count -ne 1 -or
        $hidden[0] -ne 'windows-tools') {
        throw 'settings round-trip fixture did not round-trip through the installed CLI settings reader'
    }
    return $true
}

if (-not $PlanOnly -and -not $ConfirmDisposableVM) {
    throw 'real MSI lifecycle validation requires -ConfirmDisposableVM inside a disposable Windows VM; use -PlanOnly for a read-only plan'
}
if (-not [Environment]::Is64BitOperatingSystem) {
    throw 'the current WCleaner MSI lifecycle harness requires a 64-bit Windows installation'
}
if ([string]::IsNullOrWhiteSpace($env:LOCALAPPDATA)) {
    throw 'LOCALAPPDATA is required for settings and shell-integration lifecycle validation'
}
$principal = [Security.Principal.WindowsPrincipal][Security.Principal.WindowsIdentity]::GetCurrent()
if (-not $PlanOnly -and -not $principal.IsInRole([Security.Principal.WindowsBuiltInRole]::Administrator)) {
    throw 'real per-machine MSI validation requires an elevated disposable-VM shell'
}

$olderPath = (Resolve-Path $OlderMsi -ErrorAction Stop).Path
$newerPath = (Resolve-Path $NewerMsi -ErrorAction Stop).Path
if ($olderPath -eq $newerPath) {
    throw 'older and newer MSI paths must be distinct'
}
foreach ($version in $OlderVersion, $NewerVersion) {
    if ($version -notmatch '^\d+\.\d+\.\d+$') {
        throw "MSI version '$version' is not numeric three-part"
    }
}
if ([version]$OlderVersion -ge [version]$NewerVersion) {
    throw "older version $OlderVersion must be lower than newer version $NewerVersion"
}

$installDir = Join-Path $env:ProgramFiles 'WCleaner'
$programDataWcleaner = Join-Path $env:ProgramData 'WCleaner'
$vaultDir = Join-Path $programDataWcleaner 'BackupVault'
$menuDir = Join-Path $env:ProgramData 'Microsoft\Windows\Start Menu\Programs\WCleaner'
$settingsDir = Join-Path $env:LOCALAPPDATA 'WCleaner'
$settingsPath = Join-Path $settingsDir 'settings.json'
$installPrefix = $installDir.TrimEnd('\') + '\'
$programDataPrefix = $programDataWcleaner.TrimEnd('\') + '\'
$settingsPrefix = $settingsDir.TrimEnd('\') + '\'

$reportFullPath = [System.IO.Path]::GetFullPath($ReportPath)
if ($reportFullPath -ieq $installDir -or
    $reportFullPath -ieq $programDataWcleaner -or
    $reportFullPath -ieq $settingsDir -or
    $reportFullPath.StartsWith($installPrefix, [System.StringComparison]::OrdinalIgnoreCase) -or
    $reportFullPath.StartsWith($programDataPrefix, [System.StringComparison]::OrdinalIgnoreCase) -or
    $reportFullPath.StartsWith($settingsPrefix, [System.StringComparison]::OrdinalIgnoreCase)) {
    throw 'report path must not be inside product install or data directories'
}
$reportDir = Split-Path -Parent $reportFullPath
New-Item -ItemType Directory -Force -Path $reportDir | Out-Null
$logDir = Join-Path $reportDir 'msi-logs'
New-Item -ItemType Directory -Force -Path $logDir | Out-Null

$steps = New-Object System.Collections.Generic.List[object]
$script:Steps = $steps
$failures = New-Object System.Collections.Generic.List[string]
$cleanupNotes = New-Object System.Collections.Generic.List[string]
$start = Get-Date
$installAttempted = $false
$installed = $false
$uninstallCompleted = $false
$activeMsi = $olderPath
$sentinelPath = Join-Path $vaultDir 'installer-lifecycle-retention-sentinel.txt'
$sentinelHash = ''
$sentinelCreated = $false
$settingsHash = ''
$settingsCreated = $false
$settingsRoundtripAfterInstall = $false
$settingsRoundtripAfterUpgrade = $false
$settingsRoundtripAfterRepair = $false
$shellIntegrationRegistered = $false
$shellIntegrationRegistrationVerified = $false
$shellIntegrationUpgradePreserved = $false
$shellIntegrationRepairPreserved = $false
$shellIntegrationAbsentAfterUninstall = $false
$hiveBackupId = ''
$hiveBackupManifestHash = ''
$hiveBackupArtifactCount = 0
$hiveBackupCreated = $false
$olderHash = ''
$newerHash = ''
$olderSignature = $null
$newerSignature = $null
$vaultDirExisted = Test-Path $vaultDir
$programDataWcleanerExisted = Test-Path $programDataWcleaner

try {
    Invoke-Step 'validate inputs and MSI database authoring' {
        $repoRoot = (Resolve-Path (Join-Path $PSScriptRoot '..\..')).Path
        $checkMsi = Join-Path $repoRoot 'installer\check_msi.ps1'
        & $checkMsi -MsiPath $olderPath -ExpectedVersion $OlderVersion | Out-Null
        & $checkMsi -MsiPath $newerPath -ExpectedVersion $NewerVersion | Out-Null
        $script:olderHash = File-Hash $olderPath
        $script:newerHash = File-Hash $newerPath
        $script:olderSignature = Signature-Summary $olderPath
        $script:newerSignature = Signature-Summary $newerPath
        "older=$script:olderHash; newer=$script:newerHash"
    }

    if ($PlanOnly) {
        Add-Step -Name 'plan only' -Status 'pass' -Details 'inputs validated; no install, repair, uninstall, registry, or data mutation performed'
    } else {
        Invoke-Step 'preflight clean disposable state' {
            $existing = Get-WCleanerRegistration
            if ($existing.Count -ne 0) {
                throw "WCleaner is already registered; refusing to test over non-pristine state"
            }
            if (Test-Path $installDir) {
                throw "install directory already exists: $installDir"
            }
            if (Test-Path $programDataWcleaner) {
                throw "WCleaner ProgramData state already exists: $programDataWcleaner"
            }
            if (Test-Path $settingsDir) {
                throw "WCleaner user settings state already exists: $settingsDir"
            }
            if (Test-AnyWCleanerShellVerb) {
                throw 'WCleaner shell-integration verbs already exist for the current user'
            }
            if (Test-Path $sentinelPath) {
                throw "retention sentinel already exists: $sentinelPath"
            }
            if (Test-Path $menuDir) {
                throw "Start Menu directory already exists: $menuDir"
            }
            $marker = Get-ItemProperty 'HKLM:\SOFTWARE\WCleaner' -Name installed -ErrorAction SilentlyContinue
            if ($marker) {
                throw 'HKLM\SOFTWARE\WCleaner installed marker already exists'
            }
            $processes = @(Get-Process -Name wcleaner-cli, wcleaner-desktop, wcleaner-elevated-worker -ErrorAction SilentlyContinue)
            if ($processes.Count -ne 0) {
                throw "WCleaner processes are already running: $(($processes | Select-Object -ExpandProperty Id) -join ', ')"
            }
            'no registered product, install/menu/marker/ProgramData/settings state, shell verbs, prior sentinel, or running product process'
        }

        Invoke-Step 'create synthetic backup-retention sentinel' {
            New-Item -ItemType Directory -Force -Path $vaultDir | Out-Null
            $content = "wcleaner installer lifecycle retention sentinel $([guid]::NewGuid().Guid)"
            Set-Content -Path $sentinelPath -Value $content -NoNewline -Encoding UTF8
            $script:sentinelCreated = $true
            $script:sentinelHash = File-Hash $sentinelPath
            "sha256=$script:sentinelHash"
        }


        Invoke-Step 'create valid synthetic settings' {
            New-Item -ItemType Directory -Force -Path $settingsDir | Out-Null
            $settingsJson = @'
{
  "schema_version": 1,
  "theme": "dark",
  "font_scale": 1.25,
  "language": "en",
  "start_module": "junk-files",
  "picker_compact": true,
  "hidden_modules": [
    "windows-tools"
  ]
}
'@
            $utf8NoBom = New-Object System.Text.UTF8Encoding($false)
            [System.IO.File]::WriteAllText($settingsPath, $settingsJson, $utf8NoBom)
            $script:settingsCreated = $true
            $script:settingsHash = File-Hash $settingsPath
            "sha256=$script:settingsHash"
        }

        Invoke-Step 'install older MSI' {
            $script:installAttempted = $true
            $script:activeMsi = $olderPath
            $log = Join-Path $logDir 'install-older.log'
            Invoke-MsiExec -Operation '/i' -MsiPath $olderPath -LogPath $log | Out-Null
            $script:installed = $true
            "exit=0; log=$log"
        }

        Invoke-Step 'verify older installation' {
            $versionOutput = Assert-InstalledVersion -InstallDir $installDir -ExpectedVersion $OlderVersion
            $registration = Assert-Registration -ExpectedVersion $OlderVersion -ExpectedCount 1
            $shortcutDetails = Assert-StartMenuShortcut -MenuDir $menuDir -InstallDir $installDir
            Assert-ShellIntegrationAbsent | Out-Null
            $cli = Join-Path $installDir 'wcleaner-cli.exe'
            Assert-SettingsRoundTrip -SettingsPath $settingsPath -ExpectedHash $settingsHash -CliPath $cli -LogPrefix 'settings-after-install' -LogDir $logDir | Out-Null
            $script:settingsRoundtripAfterInstall = $true
            "$versionOutput; registration=$($registration | ConvertTo-Json -Compress); $shortcutDetails; settings=roundtrip; shell=opt-in-absent"
        }

        Invoke-Step 'register shell integration' {
            $cli = Join-Path $installDir 'wcleaner-cli.exe'
            $script:shellIntegrationRegistered = $true
            $registration = Invoke-CliJson -CliPath $cli -ArgumentList 'shell-integration register --approve' -LogPrefix 'shell-register' -LogDir $logDir
            if (-not $registration.registered -or -not $registration.verified) {
                throw 'shell-integration register did not report verified registration'
            }
            $verbCount = Assert-ShellIntegrationPresent -CliPath $cli -LogPrefix 'shell-status-after-register' -LogDir $logDir
            $script:shellIntegrationRegistrationVerified = $true
            "registered_verbs=$verbCount"
        }

        Invoke-Step 'create real registry-hive backup' {
            $cli = Join-Path $installDir 'wcleaner-cli.exe'
            $stdoutPath = Join-Path $logDir 'create-hive-backup.stdout.log'
            $stderrPath = Join-Path $logDir 'create-hive-backup.stderr.log'
            $process = Start-Process -FilePath $cli `
                -ArgumentList 'backup create-hives --operation-id installer-lifecycle-retention --hive HKCU' `
                -Wait -PassThru -NoNewWindow `
                -RedirectStandardOutput $stdoutPath -RedirectStandardError $stderrPath
            $json = if (Test-Path $stdoutPath) { (Get-Content -Raw -Path $stdoutPath).Trim() } else { '' }
            if ($process.ExitCode -ne 0) {
                $stderr = if (Test-Path $stderrPath) { (Get-Content -Raw -Path $stderrPath).Trim() } else { '' }
                throw "backup create-hives failed with exit code $($process.ExitCode): $stderr $json"
            }
            $manifest = $json | ConvertFrom-Json
            $script:hiveBackupId = [string]$manifest.backup_id
            if ($script:hiveBackupId -notmatch '^[0-9a-f]{16}$') {
                throw "unexpected registry-hive backup id: $script:hiveBackupId"
            }
            $artifacts = @($manifest.hives)
            if ($artifacts.Count -ne 1 -or $artifacts[0].hive_name -ne 'HKCU') {
                throw 'registry-hive backup did not contain exactly the requested HKCU artifact'
            }
            $root = Join-Path $vaultDir "registry-hive-backups\$script:hiveBackupId"
            $manifestPath = Join-Path $root 'manifest.json'
            $script:hiveBackupManifestHash = File-Hash $manifestPath
            $artifactCount = Assert-RealHiveBackupRetention -VaultDir $vaultDir -BackupId $script:hiveBackupId -ExpectedManifestHash $script:hiveBackupManifestHash
            $script:hiveBackupArtifactCount = [int]$artifactCount
            $script:hiveBackupCreated = $true
            "backup_id=$script:hiveBackupId; artifacts=$artifactCount; manifest_sha256=$script:hiveBackupManifestHash"
        }

        Invoke-Step 'upgrade to newer MSI' {
            $script:installAttempted = $true
            $script:activeMsi = $newerPath
            $log = Join-Path $logDir 'upgrade-newer.log'
            Invoke-MsiExec -Operation '/i' -MsiPath $newerPath -LogPath $log | Out-Null
            "exit=0; log=$log"
        }

        Invoke-Step 'verify upgraded installation and retention' {
            $versionOutput = Assert-InstalledVersion -InstallDir $installDir -ExpectedVersion $NewerVersion
            $registration = Assert-Registration -ExpectedVersion $NewerVersion -ExpectedCount 1
            $shortcutDetails = Assert-StartMenuShortcut -MenuDir $menuDir -InstallDir $installDir
            if ((File-Hash $sentinelPath) -ne $sentinelHash) {
                throw 'backup-retention sentinel hash changed during upgrade'
            }
            if ((File-Hash $settingsPath) -ne $settingsHash) {
                throw 'settings hash changed during upgrade'
            }
            $hiveArtifacts = Assert-RealHiveBackupRetention -VaultDir $vaultDir -BackupId $hiveBackupId -ExpectedManifestHash $hiveBackupManifestHash
            $cli = Join-Path $installDir 'wcleaner-cli.exe'
            Assert-SettingsRoundTrip -SettingsPath $settingsPath -ExpectedHash $settingsHash -CliPath $cli -LogPrefix 'settings-after-upgrade' -LogDir $logDir | Out-Null
            $script:settingsRoundtripAfterUpgrade = $true
            $shellVerbCount = Assert-ShellIntegrationPresent -CliPath $cli -LogPrefix 'shell-status-after-upgrade' -LogDir $logDir
            $script:shellIntegrationUpgradePreserved = $true
            $recoverStdoutPath = Join-Path $logDir 'update-recover.stdout.log'
            $recoverStderrPath = Join-Path $logDir 'update-recover.stderr.log'
            $recoverProcess = Start-Process -FilePath (Join-Path $installDir 'wcleaner-cli.exe') `
                -ArgumentList 'update recover' -Wait -PassThru -NoNewWindow `
                -RedirectStandardOutput $recoverStdoutPath -RedirectStandardError $recoverStderrPath
            $recoverOutput = if (Test-Path $recoverStdoutPath) { (Get-Content -Raw -Path $recoverStdoutPath).Trim() } else { '' }
            if ($recoverProcess.ExitCode -ne 0) {
                $recoverError = if (Test-Path $recoverStderrPath) { (Get-Content -Raw -Path $recoverStderrPath).Trim() } else { '' }
                throw "update recover failed after upgrade with exit code $($recoverProcess.ExitCode): $recoverError $recoverOutput"
            }
            "$versionOutput; registration=$($registration | ConvertTo-Json -Compress); $shortcutDetails; settings=roundtrip; hive_artifacts=$hiveArtifacts; shell_verbs=$shellVerbCount; recovery=exit0"
        }

        Invoke-Step 'repair newer installation' {
            $log = Join-Path $logDir 'repair-newer.log'
            Invoke-MsiExec -Operation '/fams' -MsiPath $newerPath -LogPath $log | Out-Null
            "exit=0; log=$log"
        }

        Invoke-Step 'verify repaired installation' {
            $versionOutput = Assert-InstalledVersion -InstallDir $installDir -ExpectedVersion $NewerVersion
            Assert-Registration -ExpectedVersion $NewerVersion -ExpectedCount 1 | Out-Null
            $shortcutDetails = Assert-StartMenuShortcut -MenuDir $menuDir -InstallDir $installDir
            if ((File-Hash $settingsPath) -ne $settingsHash) {
                throw 'settings hash changed during repair'
            }
            $hiveArtifacts = Assert-RealHiveBackupRetention -VaultDir $vaultDir -BackupId $hiveBackupId -ExpectedManifestHash $hiveBackupManifestHash
            $cli = Join-Path $installDir 'wcleaner-cli.exe'
            Assert-SettingsRoundTrip -SettingsPath $settingsPath -ExpectedHash $settingsHash -CliPath $cli -LogPrefix 'settings-after-repair' -LogDir $logDir | Out-Null
            $script:settingsRoundtripAfterRepair = $true
            $shellVerbCount = Assert-ShellIntegrationPresent -CliPath $cli -LogPrefix 'shell-status-after-repair' -LogDir $logDir
            $script:shellIntegrationRepairPreserved = $true
            "$versionOutput; $shortcutDetails; settings=roundtrip; hive_artifacts=$hiveArtifacts; shell_verbs=$shellVerbCount"
        }

        Invoke-Step 'uninstall newer MSI' {
            $log = Join-Path $logDir 'uninstall.log'
            Invoke-MsiExec -Operation '/x' -MsiPath $newerPath -LogPath $log | Out-Null
            $script:installed = $false
            $script:uninstallCompleted = $true
            "exit=0; log=$log"
        }

        Invoke-Step 'verify removal, retention, and no orphan process' {
            Assert-Registration -ExpectedVersion $NewerVersion -ExpectedCount 0 | Out-Null
            if (Test-Path $installDir) {
                throw "install directory survived uninstall: $installDir"
            }
            if (Test-Path $menuDir) {
                throw "Start Menu directory survived uninstall: $menuDir"
            }
            $marker = Get-ItemProperty 'HKLM:\SOFTWARE\WCleaner' -Name installed -ErrorAction SilentlyContinue
            if ($marker) {
                throw 'HKLM\SOFTWARE\WCleaner installed marker survived uninstall'
            }
            if ((File-Hash $sentinelPath) -ne $sentinelHash) {
                throw 'backup-retention sentinel hash changed during uninstall'
            }
            if ((File-Hash $settingsPath) -ne $settingsHash) {
                throw 'settings hash changed during uninstall'
            }
            $hiveArtifacts = Assert-RealHiveBackupRetention -VaultDir $vaultDir -BackupId $hiveBackupId -ExpectedManifestHash $hiveBackupManifestHash
            Assert-ShellIntegrationAbsent | Out-Null
            $script:shellIntegrationAbsentAfterUninstall = $true
            $processes = @(Get-Process -Name wcleaner-cli, wcleaner-desktop, wcleaner-elevated-worker -ErrorAction SilentlyContinue)
            if ($processes.Count -ne 0) {
                throw "WCleaner processes survived uninstall: $(($processes | Select-Object -ExpandProperty Id) -join ', ')"
            }
            "registration/payload/menu/marker/shell verbs absent; sentinel/settings plus $hiveArtifacts hive artifact(s) retained; no product process running"
        }
    }
} catch {
    $failures.Add($_.Exception.Message) | Out-Null
} finally {
    if (-not $PlanOnly) {
        if (($installed -or $installAttempted) -and -not $uninstallCompleted) {
            try {
                $registered = @(Get-WCleanerRegistration)
                $cleanupTargets = @($registered | Where-Object { $_.PSChildName } | Select-Object -ExpandProperty PSChildName -Unique)
                if ($cleanupTargets.Count -eq 0) {
                    $cleanupTargets = @($activeMsi)
                }
                foreach ($cleanupTarget in $cleanupTargets) {
                    $cleanupLog = Join-Path $logDir "cleanup-uninstall-$($cleanupTargets.IndexOf($cleanupTarget)).log"
                    Invoke-MsiExec -Operation '/x' -MsiPath $cleanupTarget -LogPath $cleanupLog | Out-Null
                    $cleanupNotes.Add("cleanup uninstall succeeded for $cleanupTarget; log=$cleanupLog") | Out-Null
                }
            } catch {
                $cleanupNotes.Add("cleanup uninstall failed: $($_.Exception.Message)") | Out-Null
            }
        }
        if ($shellIntegrationRegistered -and (Test-AnyWCleanerShellVerb)) {
            $cli = Join-Path $installDir 'wcleaner-cli.exe'
            if (Test-Path $cli -PathType Leaf) {
                try {
                    Invoke-CliJson -CliPath $cli -ArgumentList 'shell-integration unregister --approve' -LogPrefix 'cleanup-shell-unregister' -LogDir $logDir | Out-Null
                    Assert-ShellIntegrationAbsent | Out-Null
                    $cleanupNotes.Add('shell-integration verbs removed after evidence capture') | Out-Null
                } catch {
                    $cleanupNotes.Add("shell-integration cleanup failed: $($_.Exception.Message)") | Out-Null
                }
            } else {
                $cleanupNotes.Add('shell-integration cleanup incomplete: verbs remain but the installed CLI is unavailable; disposable VM restore is required') | Out-Null
            }
        }
        if ($sentinelCreated -and (Test-Path $sentinelPath)) {
            try {
                Remove-Item $sentinelPath -Force -ErrorAction Stop
                $cleanupNotes.Add('synthetic retention sentinel removed after evidence capture') | Out-Null
            } catch {
                $cleanupNotes.Add("synthetic retention sentinel cleanup failed: $($_.Exception.Message)") | Out-Null
            }
        }
        if ($settingsCreated -and (Test-Path $settingsPath)) {
            try {
                Remove-Item $settingsPath -Force -ErrorAction Stop
                $cleanupNotes.Add('synthetic settings file removed after evidence capture') | Out-Null
            } catch {
                $cleanupNotes.Add("synthetic settings cleanup failed: $($_.Exception.Message)") | Out-Null
            }
        }
        try {
            if ($settingsCreated -and (Test-Path $settingsDir -PathType Container) -and -not (Get-ChildItem $settingsDir -Force -ErrorAction SilentlyContinue)) {
                Remove-Item $settingsDir -Force -ErrorAction Stop
            }
        } catch {
            $cleanupNotes.Add("empty settings directory cleanup failed: $($_.Exception.Message)") | Out-Null
        }
        if ($hiveBackupCreated -and $hiveBackupId -match '^[0-9a-f]{16}$') {
            try {
                $hiveRoot = Join-Path $vaultDir "registry-hive-backups\$hiveBackupId"
                $hiveManifestPath = Join-Path $hiveRoot 'manifest.json'
                if (Test-Path $hiveManifestPath -PathType Leaf) {
                    $hiveManifest = Get-Content -Raw -Path $hiveManifestPath | ConvertFrom-Json
                    foreach ($artifact in @($hiveManifest.hives)) {
                        $relative = [string]$artifact.relative_file
                        if ($relative -notmatch '^hives/[a-z0-9_-]+\.hiv$') {
                            throw "refusing cleanup of unexpected hive payload path: $relative"
                        }
                        $payloadPath = Join-Path $hiveRoot $relative
                        if (Test-Path $payloadPath -PathType Leaf) {
                            Remove-Item $payloadPath -Force -ErrorAction Stop
                        }
                    }
                    Remove-Item $hiveManifestPath -Force -ErrorAction Stop
                }
                $hivesDir = Join-Path $hiveRoot 'hives'
                if ((Test-Path $hivesDir -PathType Container) -and -not (Get-ChildItem $hivesDir -Force -ErrorAction SilentlyContinue)) {
                    Remove-Item $hivesDir -Force -ErrorAction Stop
                }
                if ((Test-Path $hiveRoot -PathType Container) -and -not (Get-ChildItem $hiveRoot -Force -ErrorAction SilentlyContinue)) {
                    Remove-Item $hiveRoot -Force -ErrorAction Stop
                    $cleanupNotes.Add("real registry-hive backup $hiveBackupId removed after evidence capture") | Out-Null
                } elseif (Test-Path $hiveRoot) {
                    $cleanupNotes.Add("real registry-hive backup $hiveBackupId partially retained because unexpected files remain") | Out-Null
                } else {
                    $cleanupNotes.Add("real registry-hive backup $hiveBackupId was already absent; no payload cleanup remained") | Out-Null
                }
            } catch {
                $cleanupNotes.Add("real registry-hive backup cleanup failed: $($_.Exception.Message)") | Out-Null
            }
        }
        try {
            if (-not $vaultDirExisted -and (Test-Path $vaultDir) -and -not (Get-ChildItem $vaultDir -Force -ErrorAction SilentlyContinue)) {
                Remove-Item $vaultDir -Force -ErrorAction Stop
            }
            if (-not $programDataWcleanerExisted -and (Test-Path $programDataWcleaner) -and -not (Get-ChildItem $programDataWcleaner -Force -ErrorAction SilentlyContinue)) {
                Remove-Item $programDataWcleaner -Force -ErrorAction Stop
            }
        } catch {
            $cleanupNotes.Add("empty sentinel directory cleanup failed: $($_.Exception.Message)") | Out-Null
        }
    }

    $report = [ordered]@{
        schema = 3
        generated_utc = (Get-Date).ToUniversalTime().ToString('o')
        duration_ms = [int64]((Get-Date) - $start).TotalMilliseconds
        os = [System.Environment]::OSVersion.VersionString
        os_build = [System.Environment]::OSVersion.Version.Build
        architecture = if ([Environment]::Is64BitOperatingSystem) { 'x64' } else { 'x86' }
        plan_only = [bool]$PlanOnly
        older_msi = [ordered]@{ path = $olderPath; version = $OlderVersion; sha256 = $olderHash; signature = $olderSignature }
        newer_msi = [ordered]@{ path = $newerPath; version = $NewerVersion; sha256 = $newerHash; signature = $newerSignature }
        install_dir = $installDir
        sentinel_path = $sentinelPath
        sentinel_sha256 = $sentinelHash
        settings_sha256 = $settingsHash
        settings_roundtrip_after_install = [bool]$settingsRoundtripAfterInstall
        settings_roundtrip_after_upgrade = [bool]$settingsRoundtripAfterUpgrade
        settings_roundtrip_after_repair = [bool]$settingsRoundtripAfterRepair
        shell_integration_key_paths = @(
            'HKCU\Software\Classes\*\shell\WCleaner.ForcedScan',
            'HKCU\Software\Classes\Directory\shell\WCleaner.ForcedScan',
            'HKCU\Software\Classes\exefile\shell\WCleaner.MonitorInstaller'
        )
        shell_integration_registration_verified = [bool]$shellIntegrationRegistrationVerified
        shell_integration_upgrade_preserved = [bool]$shellIntegrationUpgradePreserved
        shell_integration_repair_preserved = [bool]$shellIntegrationRepairPreserved
        shell_integration_absent_after_uninstall = [bool]$shellIntegrationAbsentAfterUninstall
        hive_backup_id = $hiveBackupId
        hive_backup_manifest_sha256 = $hiveBackupManifestHash
        hive_backup_artifact_count = $hiveBackupArtifactCount
        steps = $steps.ToArray()
        failures = $failures.ToArray()
        cleanup = $cleanupNotes.ToArray()
    }
    $reportJson = $report | ConvertTo-Json -Depth 8
    $utf8NoBom = New-Object System.Text.UTF8Encoding($false)
    [System.IO.File]::WriteAllText($reportFullPath, $reportJson, $utf8NoBom)
}

if ($failures.Count -ne 0) {
    Write-Error "MSI lifecycle validation failed; report: $reportFullPath"
    exit 1
}
Write-Output "MSI lifecycle validation passed; report: $reportFullPath"
