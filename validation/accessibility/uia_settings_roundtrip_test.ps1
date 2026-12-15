# WC-72 validation: settings round-trip driven through the desktop UI.
# Invokes the Settings nav button, then the Deutsch/English language
# buttons via UIA InvokePattern, requiring settings.json on disk to reflect
# each change — proving the end-to-end path from accessible control through
# validated persistence without harness-written config. Restores the
# original language afterwards. Exit 0 = pass.

param(
    [string]$Exe = 'C:\Users\Administrator\repos\wcleaner\target\debug\wcleaner-desktop.exe'
)

Add-Type -AssemblyName UIAutomationClient
Add-Type -AssemblyName UIAutomationTypes

$settingsPath = Join-Path $env:LOCALAPPDATA 'WCleaner\settings.json'

# start from a known-valid baseline so persistence is never blocked by a
# legacy invalid field (fail-closed parse reverts everything silently)
$baseline = [ordered]@{
    schema_version = 1; theme = 'light'; font_scale = 1.0; language = 'en'
    start_module = 'settings'; picker_compact = $false; minimize_to_tray = $false
    update_checks_enabled = $false; update_manifest_url = ''; update_signer_thumbprint = ''
    update_verifying_key = ''; update_key_id = ''; hidden_modules = @()
}
# note: 'settings' is NOT a valid start_module id; use programs for the baseline
$baseline.start_module = 'programs'
$original = Get-Content $settingsPath -Raw -ErrorAction SilentlyContinue
[System.IO.File]::WriteAllText($settingsPath, ($baseline | ConvertTo-Json -Compress), (New-Object System.Text.UTF8Encoding($false)))

function Get-Root($procId) {
    $p = Get-Process -Id $procId -ErrorAction SilentlyContinue
    if (-not $p -or $p.MainWindowHandle -eq 0) { return $null }
    return [System.Windows.Automation.AutomationElement]::FromHandle($p.MainWindowHandle)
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

try {
    Get-Process wcleaner-desktop -ErrorAction SilentlyContinue | Stop-Process -Force
    Start-Sleep 1
    $proc = Start-Process $Exe -PassThru
    Start-Sleep 10

    $failures = @()

    # navigate to the settings module through the accessibility tree
    if (-not (Invoke-Named (Get-Root $proc.Id) 'Settings')) {
        $failures += 'Settings nav button not invokable'
    }
    Start-Sleep 2

    $root = Get-Root $proc.Id
    # Deutsch language button must be present in the settings module
    if (-not (Invoke-Named $root 'Deutsch')) {
        $failures += 'Deutsch language button not present/invokable in settings module'
    }
    Start-Sleep 2
    $afterDe = Get-Content $settingsPath -Raw -ErrorAction SilentlyContinue
    if ($afterDe -notmatch '"language"\s*:\s*"de"') {
        $failures += 'settings.json does not contain language=de after invoking Deutsch'
    } else {
        Write-Output 'language persisted as de after UI invoke: yes'
    }

    # round-trip back to English through the UI
    if (-not (Invoke-Named (Get-Root $proc.Id) 'English')) {
        $failures += 'English language button not invokable for round-trip'
    }
    Start-Sleep 2
    $afterEn = Get-Content $settingsPath -Raw -ErrorAction SilentlyContinue
    if ($afterEn -notmatch '"language"\s*:\s*"en"') {
        $failures += 'settings.json does not round-trip back to language=en'
    } else {
        Write-Output 'language round-tripped to en through the UI: yes'
    }

    Get-Process wcleaner-desktop -ErrorAction SilentlyContinue | Stop-Process -Force

    if ($failures.Count -eq 0) {
        Write-Output 'RESULT settings round-trip validation passed'
        exit 0
    }
    foreach ($f in $failures) { Write-Output "FAIL: $f" }
    exit 1
} finally {
    if ($original) { [System.IO.File]::WriteAllText($settingsPath, $original, (New-Object System.Text.UTF8Encoding($false))) }
    Get-Process wcleaner-desktop -ErrorAction SilentlyContinue | Stop-Process -Force -ErrorAction SilentlyContinue
}
