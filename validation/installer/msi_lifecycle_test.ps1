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

if (-not $PlanOnly -and -not $ConfirmDisposableVM) {
    throw 'real MSI lifecycle validation requires -ConfirmDisposableVM inside a disposable Windows VM; use -PlanOnly for a read-only plan'
}
if (-not [Environment]::Is64BitOperatingSystem) {
    throw 'the current WCleaner MSI lifecycle harness requires a 64-bit Windows installation'
}
if ([string]::IsNullOrWhiteSpace($env:LOCALAPPDATA)) {
    throw 'LOCALAPPDATA is required for settings-retention validation'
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
            'no registered product, install/menu/marker/ProgramData/settings state, prior sentinel, or running product process'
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
  "start_module": "programs"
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
            "$versionOutput; registration=$($registration | ConvertTo-Json -Compress); $shortcutDetails"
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
            "$versionOutput; registration=$($registration | ConvertTo-Json -Compress); $shortcutDetails; settings=retained; hive_artifacts=$hiveArtifacts; recovery=exit0"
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
            "$versionOutput; $shortcutDetails; settings=retained; hive_artifacts=$hiveArtifacts"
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
            $processes = @(Get-Process -Name wcleaner-cli, wcleaner-desktop, wcleaner-elevated-worker -ErrorAction SilentlyContinue)
            if ($processes.Count -ne 0) {
                throw "WCleaner processes survived uninstall: $(($processes | Select-Object -ExpandProperty Id) -join ', ')"
            }
            "registration/payload/menu/marker absent; sentinel/settings plus $hiveArtifacts hive artifact(s) retained; no product process running"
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
        schema = 2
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
