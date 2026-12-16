# WC-74 validation: desktop update surface driven through UI Automation in an
# isolated profile. The only network contact is the explicitly configured
# loopback refusal endpoint. The harness never enables the real scheduled task,
# downloads a package, starts an installer, reads the protected journal, or
# restores files. Exit 0 = pass.

param(
    [string]$Exe = 'C:\Users\Administrator\repos\wcleaner\target\debug\wcleaner-desktop.exe'
)

$ErrorActionPreference = 'Stop'
Add-Type -AssemblyName UIAutomationClient
Add-Type -AssemblyName UIAutomationTypes

function Sha256Hex([string]$Text) {
    $sha = [System.Security.Cryptography.SHA256]::Create()
    try {
        $bytes = [System.Text.Encoding]::UTF8.GetBytes($Text)
        return (($sha.ComputeHash($bytes) | ForEach-Object { $_.ToString('x2') }) -join '')
    } finally {
        $sha.Dispose()
    }
}

function Get-Root($procId) {
    $p = Get-Process -Id $procId -ErrorAction SilentlyContinue
    if (-not $p -or $p.MainWindowHandle -eq 0) { return $null }
    return [System.Windows.Automation.AutomationElement]::FromHandle($p.MainWindowHandle)
}

function Wait-Root($procId, [int]$Seconds) {
    $deadline = (Get-Date).AddSeconds($Seconds)
    while ((Get-Date) -lt $deadline) {
        $root = Get-Root $procId
        if ($root) { return $root }
        Start-Sleep -Milliseconds 500
    }
    return $null
}

function Invoke-Named($rootEl, [string]$name) {
    $cond = New-Object System.Windows.Automation.AndCondition(
        (New-Object System.Windows.Automation.PropertyCondition([System.Windows.Automation.AutomationElement]::ControlTypeProperty, [System.Windows.Automation.ControlType]::Button)),
        (New-Object System.Windows.Automation.PropertyCondition([System.Windows.Automation.AutomationElement]::NameProperty, $name))
    )
    $el = $rootEl.FindFirst([System.Windows.Automation.TreeScope]::Subtree, $cond)
    if (-not $el) { return $false }
    try {
        $el.GetCurrentPattern([System.Windows.Automation.InvokePattern]::Pattern).Invoke()
        return $true
    } catch { return $false }
}

function Find-Text($rootEl, [string]$needle) {
    if (-not $rootEl) { return $false }
    $all = $rootEl.FindAll([System.Windows.Automation.TreeScope]::Subtree, [System.Windows.Automation.Condition]::TrueCondition)
    foreach ($el in $all) {
        try {
            if ($el.Current.Name -and $el.Current.Name.Contains($needle)) { return $true }
        } catch {}
    }
    return $false
}

function Wait-Text($procId, [string]$needle, [int]$Seconds) {
    $deadline = (Get-Date).AddSeconds($Seconds)
    while ((Get-Date) -lt $deadline) {
        if (Find-Text (Get-Root $procId) $needle) { return $true }
        Start-Sleep -Milliseconds 500
    }
    return $false
}

function Find-Edit($rootEl, [string]$name) {
    if (-not $rootEl) { return $false }
    $cond = New-Object System.Windows.Automation.AndCondition(
        (New-Object System.Windows.Automation.PropertyCondition([System.Windows.Automation.AutomationElement]::ControlTypeProperty, [System.Windows.Automation.ControlType]::Edit)),
        (New-Object System.Windows.Automation.PropertyCondition([System.Windows.Automation.AutomationElement]::NameProperty, $name))
    )
    return [bool]$rootEl.FindFirst([System.Windows.Automation.TreeScope]::Subtree, $cond)
}

if (-not (Test-Path $Exe)) { Write-Output "FAIL: desktop executable missing: $Exe"; exit 1 }
$cli = Join-Path (Split-Path -Parent $Exe) 'wcleaner-cli.exe'
if (-not (Test-Path $cli)) { Write-Output "FAIL: sibling CLI required for update delegation missing: $cli"; exit 1 }

$repoRoot = [System.IO.Path]::GetFullPath((Join-Path $PSScriptRoot '..\..'))
$workspaceToml = Get-Content (Join-Path $repoRoot 'Cargo.toml') -Raw
if ($workspaceToml -notmatch '(?ms)^\[workspace\.package\]\s*^version\s*=\s*"([^"]+)"') {
    Write-Output 'FAIL: workspace version unavailable for cache fixture'
    exit 1
}
$currentVersion = $Matches[1]

$isolated = Join-Path $env:TEMP ('wc-update-uia-' + [guid]::NewGuid().ToString('N'))
$localAppData = Join-Path $isolated 'LocalAppData'
$programData = Join-Path $isolated 'ProgramData'
$isolatedTemp = Join-Path $isolated 'Temp'
$wcLocal = Join-Path $localAppData 'WCleaner'
New-Item -ItemType Directory -Force -Path $wcLocal, $programData, $isolatedTemp | Out-Null

$manifestUrl = 'https://127.0.0.1:1/manifest.json'
$signer = 'a' * 40
$verifyingKey = 'b' * 64
$keyId = 'uia-update-validation'
$settings = [ordered]@{
    schema_version = 1
    theme = 'light'
    font_scale = 1.0
    font_family = 'system'
    language = 'en'
    start_module = 'programs'
    picker_compact = $false
    minimize_to_tray = $false
    update_checks_enabled = $true
    update_manifest_url = $manifestUrl
    update_signer_thumbprint = $signer
    update_verifying_key = $verifyingKey
    update_key_id = $keyId
    hidden_modules = @()
}
$settingsPath = Join-Path $wcLocal 'settings.json'
[System.IO.File]::WriteAllText($settingsPath, ($settings | ConvertTo-Json -Compress), (New-Object System.Text.UTF8Encoding($false)))

$cache = [ordered]@{
    schema_version = 1
    outcome = 'update_available'
    current_version = $currentVersion
    version = '99.0.0'
    size_bytes = 1234
    release_notes_url = $null
    manifest_fingerprint = Sha256Hex $manifestUrl
    signer_thumbprint = $signer
    update_key_id = $keyId
    verifying_key_fingerprint = Sha256Hex $verifyingKey
    checked_epoch_seconds = [DateTimeOffset]::UtcNow.ToUnixTimeSeconds()
}
$cachePath = Join-Path $wcLocal 'update-check.json'
[System.IO.File]::WriteAllText($cachePath, ($cache | ConvertTo-Json -Compress), (New-Object System.Text.UTF8Encoding($false)))
$settingsHashBefore = (Get-FileHash $settingsPath -Algorithm SHA256).Hash
$cacheHashBefore = (Get-FileHash $cachePath -Algorithm SHA256).Hash

$proc = $null
$failures = @()
try {
    $psi = New-Object System.Diagnostics.ProcessStartInfo
    $psi.FileName = $Exe
    $psi.UseShellExecute = $false
    $psi.WorkingDirectory = Split-Path -Parent $Exe
    $psi.EnvironmentVariables['LOCALAPPDATA'] = $localAppData
    $psi.EnvironmentVariables['PROGRAMDATA'] = $programData
    $psi.EnvironmentVariables['TEMP'] = $isolatedTemp
    $psi.EnvironmentVariables['TMP'] = $isolatedTemp
    $psi.EnvironmentVariables['WCDESKTOP_START_MODULE'] = 'settings'
    $proc = [System.Diagnostics.Process]::Start($psi)

    $root = Wait-Root $proc.Id 25
    if (-not $root) {
        $failures += 'desktop window did not appear'
    } else {
        if (-not (Wait-Text $proc.Id 'WCleaner update 99.0.0 is available' 8)) {
            $failures += 'validated scheduled-check notice did not render as startup update prompt'
        }
        foreach ($label in @('Manifest URL', 'Signer thumbprint', 'Signing key id', 'Manifest verifying key')) {
            if (-not (Find-Edit (Get-Root $proc.Id) $label)) {
                $failures += "update input missing or inaccessible: $label"
            }
        }
        foreach ($label in @('Save update settings', 'Check now', 'Enable daily checks', 'Disable daily checks', 'Schedule status', 'Check recovery')) {
            if (-not (Find-Text (Get-Root $proc.Id) $label)) {
                $failures += "update action missing: $label"
            }
        }

        if (-not (Invoke-Named (Get-Root $proc.Id) 'Check now')) {
            $failures += 'Check now button not invokable'
        } elseif (-not (Wait-Text $proc.Id 'update manifest fetch failed' 25)) {
            $failures += 'loopback CLI manifest failure did not surface in the desktop update state'
        }

        if (-not (Invoke-Named (Get-Root $proc.Id) 'Check recovery')) {
            $failures += 'Check recovery button not invokable'
        } elseif (-not (Wait-Text $proc.Id 'No interrupted update is pending' 15)) {
            $failures += 'isolated no-op CLI recovery inspection did not surface in the desktop update state'
        }
    }

    if ((Get-FileHash $settingsPath -Algorithm SHA256).Hash -ne $settingsHashBefore) {
        $failures += 'read-only failed update check mutated settings.json'
    }
    if ((Get-FileHash $cachePath -Algorithm SHA256).Hash -ne $cacheHashBefore) {
        $failures += 'failed update check overwrote the prior informational notice cache'
    }

    if ($failures.Count -eq 0) {
        # A notice is a point-in-time result for the exact running binary. After
        # an upgrade/rollback it must be hidden rather than telling the operator
        # that the version they are already running is still newly available.
        try { Stop-Process -Id $proc.Id -Force -ErrorAction SilentlyContinue } catch {}
        try { [void]$proc.WaitForExit(10000) } catch {}
        $staleCache = Get-Content $cachePath -Raw | ConvertFrom-Json
        $staleCache.current_version = '0.0.0'
        [System.IO.File]::WriteAllText($cachePath, ($staleCache | ConvertTo-Json -Compress), (New-Object System.Text.UTF8Encoding($false)))
        $proc = [System.Diagnostics.Process]::Start($psi)
        $staleRoot = Wait-Root $proc.Id 25
        if (-not $staleRoot) {
            $failures += 'desktop window did not reappear for stale-cache validation'
        } elseif (Wait-Text $proc.Id 'WCleaner update 99.0.0 is available' 5) {
            $failures += 'cache recorded by a different product version still rendered as an update prompt'
        }
    }
} catch {
    $failures += $_.Exception.Message
} finally {
    if ($proc) {
        try { Stop-Process -Id $proc.Id -Force -ErrorAction SilentlyContinue } catch {}
    }
    Remove-Item $isolated -Recurse -Force -ErrorAction SilentlyContinue
}

if ($failures.Count -eq 0) {
    Write-Output 'RESULT desktop update workflow validation passed'
    exit 0
}
foreach ($failure in $failures) { Write-Output "FAIL: $failure" }
exit 1
