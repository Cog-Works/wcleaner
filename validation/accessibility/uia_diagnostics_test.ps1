$ErrorActionPreference = 'Stop'
Add-Type -AssemblyName UIAutomationClient
$fail = @()
function Invoke-Named($rootEl, [string]$name) {
    $cond = New-Object System.Windows.Automation.AndCondition(
        (New-Object System.Windows.Automation.PropertyCondition([System.Windows.Automation.AutomationElement]::ControlTypeProperty, [System.Windows.Automation.ControlType]::Button)),
        (New-Object System.Windows.Automation.PropertyCondition([System.Windows.Automation.AutomationElement]::NameProperty, $name))
    )
    $el = $rootEl.FindFirst([System.Windows.Automation.TreeScope]::Subtree, $cond)
    if (-not $el) { return $false }
    try { $el.GetCurrentPattern([System.Windows.Automation.InvokePattern]::Pattern).Invoke(); return $true } catch { return $false }
}
function Find-Text($rootEl, [string]$needle) {
    $all = $rootEl.FindAll([System.Windows.Automation.TreeScope]::Subtree, [System.Windows.Automation.Condition]::TrueCondition)
    foreach ($el in $all) { try { if ($el.Current.Name -and $el.Current.Name.Contains($needle)) { return $true } } catch {} }
    return $false
}
$exportDir = Join-Path $env:LOCALAPPDATA 'WCleaner\exports'
if (Test-Path $exportDir) { Remove-Item $exportDir -Recurse -Force }
Get-Process wcleaner-desktop -ErrorAction SilentlyContinue | Stop-Process -Force
Start-Sleep 1
$proc = Start-Process 'C:\Users\Administrator\repos\wcleaner\target\debug\wcleaner-desktop.exe' -PassThru
Start-Sleep 8
$root = [System.Windows.Automation.AutomationElement]::RootElement
$cond = New-Object System.Windows.Automation.PropertyCondition([System.Windows.Automation.AutomationElement]::NameProperty, 'WCleaner')
$win = $root.FindFirst([System.Windows.Automation.TreeScope]::Children, $cond)
if (-not $win) { Write-Host 'FAIL: no window'; Stop-Process -Id $proc.Id -Force; exit 1 }
if (-not (Invoke-Named $win 'Settings')) { $fail += 'settings nav invoke' ; }
Start-Sleep 2
if (-not (Invoke-Named $win 'Prepare diagnostic export')) { $fail += 'prepare button missing/invoke failed' }
Start-Sleep 3
$win = $root.FindFirst([System.Windows.Automation.TreeScope]::Children, $cond)
if (-not (Find-Text $win 'Review this diagnostic export')) { $fail += 'review text absent after prepare' }
if ((Test-Path $exportDir) -and ((Get-ChildItem $exportDir -ErrorAction SilentlyContinue).Count -gt 0)) { $fail += 'export file exists BEFORE confirm (review boundary violated)' }
if (-not (Invoke-Named $win 'Write reviewed export')) { $fail += 'write-reviewed button missing' }
Start-Sleep 2
$win = $root.FindFirst([System.Windows.Automation.TreeScope]::Children, $cond)
if (-not (Find-Text $win 'nothing was uploaded')) { $fail += 'written confirmation absent' }
$files = Get-ChildItem $exportDir -ErrorAction SilentlyContinue
if (-not $files -or $files.Count -ne 1) { $fail += "expected exactly one export file, found $($files.Count)" } else {
    $json = Get-Content $files[0].FullName -Raw | ConvertFrom-Json
    if (-not $json.redaction_counts) { $fail += 'export lacks redaction counts' }
    $raw = Get-Content $files[0].FullName -Raw
    if ($raw.Contains('Administrator')) { $fail += 'unredacted username in export' }
    Write-Host ('export bytes: ' + $files[0].Length + ' redactions: ' + ($json.redaction_counts.PSObject.Properties.Count))
}
Stop-Process -Id $proc.Id -Force -ErrorAction SilentlyContinue
if ($fail.Count -eq 0) { Write-Host 'RESULT diagnostics export validation passed'; exit 0 }
foreach ($f in $fail) { Write-Host "FAIL: $f" }
exit 1
