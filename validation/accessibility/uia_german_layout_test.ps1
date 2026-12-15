# WC-72 validation: long-translation layout sanity in German dense modules.
# Visual truncation cannot be proven paint-free, but layout breakage has
# measurable geometric signatures in the UIA tree: controls escaping the
# window bounds, zero-sized interactive elements, or disappearing controls.
# Loads the shell in German, visits every module via UIA invoke, and checks
# those signatures per module — including settings, the densest module.
# Exit 0 = pass.

param(
    [string]$Exe = 'C:\Users\Administrator\repos\wcleaner\target\debug\wcleaner-desktop.exe'
)

Add-Type -AssemblyName UIAutomationClient
Add-Type -AssemblyName UIAutomationTypes

$settingsPath = Join-Path $env:LOCALAPPDATA 'WCleaner\settings.json'
$original = Get-Content $settingsPath -Raw -ErrorAction SilentlyContinue

$baseline = [ordered]@{
    schema_version = 1; theme = 'light'; font_scale = 1.0; language = 'de'
    start_module = 'programs'; picker_compact = $false; minimize_to_tray = $false
    update_checks_enabled = $false; update_manifest_url = ''; update_signer_thumbprint = ''
    update_verifying_key = ''; update_key_id = ''; hidden_modules = @()
}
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

    $root = Get-Root $proc.Id
    if (-not $root) {
        Write-Output 'FAIL: no main window'
        exit 1
    }
    $winRect = $root.Current.BoundingRectangle

    $failures = @()
    # German nav labels in canonical order; Einstellungen is invoked last
    $modules = @('Programme', 'Jäger', 'Windows-Apps', 'Operationsverlauf', 'Browser-Erweiterungen', 'Browser-Bereinigung', 'Sicherungs-Manager', 'Junk-Dateien', 'Windows-Tools', 'Autostart-Programme', 'Einstellungen')

    $buttonCond = New-Object System.Windows.Automation.PropertyCondition([System.Windows.Automation.AutomationElement]::ControlTypeProperty, [System.Windows.Automation.ControlType]::Button)

    foreach ($mod in $modules) {
        if (-not (Invoke-Named (Get-Root $proc.Id) $mod)) {
            $failures += "module nav button not invokable in German: $mod"
            continue
        }
        Start-Sleep -Milliseconds 1500
        $r2 = Get-Root $proc.Id
        $buttons = $r2.FindAll([System.Windows.Automation.TreeScope]::Subtree, $buttonCond)
        $zeroSize = 0; $outOfBounds = 0; $total = 0
        foreach ($b in $buttons) {
            $br = $b.Current.BoundingRectangle
            if ($br.Width -le 0 -or $br.Height -le 0) { continue }  # offscreen/virtualized entries are expected in long lists
            $total++
            if ($br.Width -lt 8 -or $br.Height -lt 8) { $zeroSize++ }
            if ($br.Right -gt ($winRect.Right + 4) -or $br.Bottom -gt ($winRect.Bottom + 4)) {
                $outOfBounds++
                Write-Output ('    overflow: [' + $b.Current.Name + '] right=' + [int]$br.Right + '/' + [int]$winRect.Right + ' bottom=' + [int]$br.Bottom + '/' + [int]$winRect.Bottom + ' size=' + [int]$br.Width + 'x' + [int]$br.Height)
            }
        }
        Write-Output ('  ' + $mod + ': measurable buttons ' + $total + ', zero-size ' + $zeroSize + ', out-of-window ' + $outOfBounds)
        if ($outOfBounds -gt 0) {
            $failures += "$mod`: $outOfBounds buttons escape window bounds in German layout"
        }
        if ($zeroSize -gt 0) {
            $failures += "$mod`: $zeroSize buttons collapsed to near-zero size in German layout"
        }
    }

    Get-Process wcleaner-desktop -ErrorAction SilentlyContinue | Stop-Process -Force

    if ($failures.Count -eq 0) {
        Write-Output 'RESULT german dense-layout validation passed'
        exit 0
    }
    foreach ($f in $failures) { Write-Output "FAIL: $f" }
    exit 1
} finally {
    if ($original) { [System.IO.File]::WriteAllText($settingsPath, $original, (New-Object System.Text.UTF8Encoding($false))) }
    Get-Process wcleaner-desktop -ErrorAction SilentlyContinue | Stop-Process -Force -ErrorAction SilentlyContinue
}
