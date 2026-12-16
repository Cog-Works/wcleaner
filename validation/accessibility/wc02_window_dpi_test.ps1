# Synthetic contract tests only. No window interaction, display change or fixture launch.
$ErrorActionPreference = 'Stop'
. (Join-Path $PSScriptRoot 'wc02_window_dpi.ps1')

foreach ($dpi in 96, 120, 144, 168, 192) {
    $sample = [pscustomobject]@{ Dpi = $dpi; Awareness = 2 }
    $label = Confirm-Wc02WindowDpi $sample $dpi
    if ($label -ne "window DPI $dpi ($([int]($dpi / 0.96))%, per-monitor-aware)") {
        throw "Incorrect DPI label: $label"
    }
}

if ((Confirm-Wc02WindowDpi (Get-Wc02WindowDpi ([IntPtr]::Zero)) 0) -notlike '*unavailable*') {
    throw 'Unknown DPI was silently substituted'
}

foreach ($sample in @(
    $null
    [pscustomobject]@{ Dpi = 96; Awareness = 0 }
    [pscustomobject]@{ Dpi = 96; Awareness = 1 }
    [pscustomobject]@{ Dpi = 144; Awareness = 2 }
)) {
    $rejected = $false
    try { Confirm-Wc02WindowDpi $sample 96 | Out-Null }
    catch { if ($_.Exception.Message -notlike 'Expected a per-monitor-aware*') { throw }; $rejected = $true }
    if (-not $rejected) { throw "Accepted an unverified DPI sample: $sample" }
}

foreach ($file in 'wc02_10k_render_test.ps1', 'wc02_checked_tree_test.ps1') {
    $parseErrors = $null
    $path = Join-Path $PSScriptRoot $file
    $null = [System.Management.Automation.Language.Parser]::ParseFile($path, [ref]$null, [ref]$parseErrors)
    if ($parseErrors) { throw "Invalid $file syntax: $parseErrors" }
}
Write-Output 'WC-02 synthetic DPI policy and harness syntax checks passed'
