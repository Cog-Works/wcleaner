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

if (-not $PlanOnly -and -not $ConfirmDisposableVM) {
    throw 'real MSI lifecycle validation requires -ConfirmDisposableVM inside a disposable Windows VM; use -PlanOnly for a read-only plan'
}
if (-not [Environment]::Is64BitOperatingSystem) {
    throw 'the current WCleaner MSI lifecycle harness requires a 64-bit Windows installation'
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

$reportFullPath = [System.IO.Path]::GetFullPath($ReportPath)
$reportDir = Split-Path -Parent $reportFullPath
New-Item -ItemType Directory -Force -Path $reportDir | Out-Null
$logDir = Join-Path $reportDir 'msi-logs'
New-Item -ItemType Directory -Force -Path $logDir | Out-Null

$installDir = Join-Path $env:ProgramFiles 'WCleaner'
$programDataWcleaner = Join-Path $env:ProgramData 'WCleaner'
$vaultDir = Join-Path $programDataWcleaner 'BackupVault'
$menuDir = Join-Path $env:ProgramData 'Microsoft\Windows\Start Menu\Programs\WCleaner'
$installPrefix = $installDir.TrimEnd('\') + '\'
$programDataPrefix = $programDataWcleaner.TrimEnd('\') + '\'
if ($reportFullPath.StartsWith($installPrefix, [System.StringComparison]::OrdinalIgnoreCase) -or
    $reportFullPath.StartsWith($programDataPrefix, [System.StringComparison]::OrdinalIgnoreCase)) {
    throw 'report path must not be inside product install or data directories'
}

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
            'no registered product, install/menu/marker state, prior sentinel, or running product process'
        }

        Invoke-Step 'create synthetic backup-retention sentinel' {
            New-Item -ItemType Directory -Force -Path $vaultDir | Out-Null
            $content = "wcleaner installer lifecycle retention sentinel $([guid]::NewGuid().Guid)"
            Set-Content -Path $sentinelPath -Value $content -NoNewline -Encoding UTF8
            $script:sentinelHash = File-Hash $sentinelPath
            "sha256=$script:sentinelHash"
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
            "$versionOutput; registration=$($registration | ConvertTo-Json -Compress)"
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
            if ((File-Hash $sentinelPath) -ne $sentinelHash) {
                throw 'backup-retention sentinel hash changed during upgrade'
            }
            $recoverOutput = (& (Join-Path $installDir 'wcleaner-cli.exe') update recover 2>&1 | Out-String).Trim()
            if ($LASTEXITCODE -ne 0) {
                throw "update recover failed after upgrade with exit code ${LASTEXITCODE}: $recoverOutput"
            }
            "$versionOutput; registration=$($registration | ConvertTo-Json -Compress); recovery=exit0"
        }

        Invoke-Step 'repair newer installation' {
            $log = Join-Path $logDir 'repair-newer.log'
            Invoke-MsiExec -Operation '/fams' -MsiPath $newerPath -LogPath $log | Out-Null
            "exit=0; log=$log"
        }

        Invoke-Step 'verify repaired installation' {
            $versionOutput = Assert-InstalledVersion -InstallDir $installDir -ExpectedVersion $NewerVersion
            Assert-Registration -ExpectedVersion $NewerVersion -ExpectedCount 1 | Out-Null
            $versionOutput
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
            $processes = @(Get-Process -Name wcleaner-cli, wcleaner-desktop, wcleaner-elevated-worker -ErrorAction SilentlyContinue)
            if ($processes.Count -ne 0) {
                throw "WCleaner processes survived uninstall: $(($processes | Select-Object -ExpandProperty Id) -join ', ')"
            }
            'registration/payload/menu/marker absent; sentinel retained; no product process running'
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
        if (Test-Path $sentinelPath) {
            try {
                Remove-Item $sentinelPath -Force -ErrorAction Stop
                $cleanupNotes.Add('synthetic retention sentinel removed after evidence capture') | Out-Null
            } catch {
                $cleanupNotes.Add("synthetic retention sentinel cleanup failed: $($_.Exception.Message)") | Out-Null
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
        schema = 1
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
