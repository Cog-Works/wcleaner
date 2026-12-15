# WC-72 localization validation: German rendering through the live UIA tree.
# The smoke harness could never deliver runtime localization evidence on this
# machine (GPU-less, paint-unreliable), but the accessibility tree is
# paint-independent: flipping the persisted language to German, relaunching,
# and reading the UIA tree proves the overlay actually applies at runtime.
# Restores the original settings afterwards. Exit 0 = pass.

param(
    [string]$Exe = 'C:\Users\Administrator\repos\wcleaner\target\debug\wcleaner-desktop.exe'
)

Add-Type -AssemblyName UIAutomationClient
Add-Type -AssemblyName UIAutomationTypes

$settingsPath = Join-Path $env:LOCALAPPDATA 'WCleaner\settings.json'
$original = Get-Content $settingsPath -Raw -ErrorAction SilentlyContinue

# flip language to German, keep everything else as-is
# Write a complete valid settings document rather than mutating whatever is
# on disk: settings parsing is deliberately fail-closed (one invalid field
# reverts the entire file to defaults), and a legacy start_module value on
# this machine would silently defeat the language flip.
$json = [ordered]@{
    schema_version = 1
    theme = 'light'
    font_scale = 1.0
    language = 'de'
    start_module = 'programs'
    picker_compact = $false
    minimize_to_tray = $false
    update_checks_enabled = $false
    update_manifest_url = ''
    update_signer_thumbprint = ''
    update_verifying_key = ''
    update_key_id = ''
    hidden_modules = @()
}
[System.IO.File]::WriteAllText($settingsPath, ($json | ConvertTo-Json -Compress), (New-Object System.Text.UTF8Encoding($false)))

try {
    $proc = Get-Process wcleaner-desktop -ErrorAction SilentlyContinue
    if ($proc) { $proc | Stop-Process -Force; Start-Sleep 1 }
    $proc = Start-Process $Exe -PassThru
    Start-Sleep 10

    $p = Get-Process -Id $proc.Id -ErrorAction SilentlyContinue
    if (-not $p -or $p.MainWindowHandle -eq 0) {
        Write-Output 'FAIL: no main window'
        exit 1
    }
    $root = [System.Windows.Automation.AutomationElement]::FromHandle($p.MainWindowHandle)

    $walker = [System.Windows.Automation.TreeWalker]::ContentViewWalker
    $names = New-Object System.Collections.Generic.List[string]
    function Walk($node, $depth) {
        if (-not $node -or $depth -gt 16) { return }
        if ($node.Current.Name) { $script:names.Add($node.Current.Name) }
        $child = $walker.GetFirstChild($node)
        while ($child) { Walk $child ($depth + 1); $child = $walker.GetNextSibling($child) }
    }
    Walk $root 0

    # German overlay expectations: nav labels + action labels that only exist
    # when the overlay actually applies
    $expected = @('Programme', 'Einstellungen')
    $englishLeaks = @('Programs', 'Settings')
    $failures = @()
    foreach ($e in $expected) {
        if (-not $names.Contains($e)) { $failures += "missing German string in live tree: $e" }
    }
    foreach ($leak in $englishLeaks) {
        # nav names must not be English once German applies (English words may
        # legitimately appear in data content, but nav labels are exact)
        if ($names.Contains($leak)) { $failures += "English nav label leaked into German rendering: $leak" }
    }
    Write-Output ('elements with names: ' + $names.Count)
    Write-Output ('sample: ' + (($names | Select-Object -First 8) -join ' | '))

    $proc | Stop-Process -Force -ErrorAction SilentlyContinue

    if ($failures.Count -eq 0) {
        Write-Output 'RESULT german runtime localization validation passed'
        exit 0
    }
    foreach ($f in $failures) { Write-Output "FAIL: $f" }
    exit 1
} finally {
    if ($original) { [System.IO.File]::WriteAllText($settingsPath, $original, (New-Object System.Text.UTF8Encoding($false))) }
    Get-Process wcleaner-desktop -ErrorAction SilentlyContinue | Stop-Process -Force -ErrorAction SilentlyContinue
}
