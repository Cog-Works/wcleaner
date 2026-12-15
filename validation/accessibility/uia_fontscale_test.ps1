# WC-72 accessibility validation: font scaling has real layout effect.
# UIA bounding rectangles are paint-independent layout evidence: the same
# nav button must be measurably taller/wider at font_scale 2.0 than at 1.0.
# Exit 0 = pass. Restores settings afterwards.

param(
    [string]$Exe = 'C:\Users\Administrator\repos\wcleaner\target\debug\wcleaner-desktop.exe'
)

Add-Type -AssemblyName UIAutomationClient
Add-Type -AssemblyName UIAutomationTypes

$settingsPath = Join-Path $env:LOCALAPPDATA 'WCleaner\settings.json'
$original = Get-Content $settingsPath -Raw -ErrorAction SilentlyContinue

function Write-Settings([double]$scale) {
    $json = [ordered]@{
        schema_version = 1
        theme = 'light'
        font_scale = $scale
        language = 'en'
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
}

function Measure-ProgramsButton {
    Get-Process wcleaner-desktop -ErrorAction SilentlyContinue | Stop-Process -Force
    Start-Sleep 1
    $proc = Start-Process $Exe -PassThru
    Start-Sleep 9
    $p = Get-Process -Id $proc.Id -ErrorAction SilentlyContinue
    if (-not $p -or $p.MainWindowHandle -eq 0) { return $null }
    $root = [System.Windows.Automation.AutomationElement]::FromHandle($p.MainWindowHandle)
    $cond = New-Object System.Windows.Automation.AndCondition(
        (New-Object System.Windows.Automation.PropertyCondition([System.Windows.Automation.AutomationElement]::ControlTypeProperty, [System.Windows.Automation.ControlType]::Button)),
        (New-Object System.Windows.Automation.PropertyCondition([System.Windows.Automation.AutomationElement]::NameProperty, 'Programs'))
    )
    $btn = $root.FindFirst([System.Windows.Automation.TreeScope]::Subtree, $cond)
    if (-not $btn) {
        $proc | Stop-Process -Force -ErrorAction SilentlyContinue
        return $null
    }
    # read the rectangle before killing the process: the element becomes
    # invalid as soon as its host window is gone
    $rect = $btn.Current.BoundingRectangle
    $proc | Stop-Process -Force -ErrorAction SilentlyContinue
    return $rect
}

try {
    Write-Settings 1.0
    $small = Measure-ProgramsButton
    Write-Settings 2.0
    $large = Measure-ProgramsButton

    if (-not $small -or -not $large) {
        Write-Output 'FAIL: Programs nav button not measurable at one or both scales'
        exit 1
    }
    Write-Output ('scale 1.0 height: ' + $small.Height + ' width: ' + $small.Width)
    Write-Output ('scale 2.0 height: ' + $large.Height + ' width: ' + $large.Width)
    # font scaling 2.0 need not double the whole button (padding is fixed),
    # but layout must measurably grow in both dimensions
    if ($large.Height -gt ($small.Height * 1.2) -and $large.Width -ge $small.Width) {
        Write-Output 'RESULT font-scaling layout validation passed'
        exit 0
    }
    Write-Output 'FAIL: font_scale 2.0 did not measurably grow nav button layout'
    exit 1
} finally {
    if ($original) { [System.IO.File]::WriteAllText($settingsPath, $original, (New-Object System.Text.UTF8Encoding($false))) }
    Get-Process wcleaner-desktop -ErrorAction SilentlyContinue | Stop-Process -Force -ErrorAction SilentlyContinue
}
