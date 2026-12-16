# WC-02 checked-tree keyboard and visible-rendering evidence.
# Drives the desktop fixture tree with real OS-level keystrokes, verifies the
# same state transitions a screen reader consumes, and captures the painted
# expanded/checked tree. Read-only: the fixture writes only its own temporary
# state journal and the chosen screenshot path.

param(
    [string]$Exe = 'C:\Users\Administrator\repos\wcleaner\target\debug\wcleaner-desktop.exe',
    [string]$CapturePath = (Join-Path $env:TEMP 'wcleaner-wc02-checked-tree.png'),
    [ValidateRange(96,192)][int]$ExpectedDpi = 0
)

$ErrorActionPreference = 'Stop'
. (Join-Path $PSScriptRoot 'wc02_window_dpi.ps1')
Add-Type -AssemblyName System.Drawing
Add-Type -AssemblyName UIAutomationClient
Add-Type -AssemblyName UIAutomationTypes

Add-Type -TypeDefinition @"
using System;
using System.Runtime.InteropServices;
public class Wc02TreeInput {
    [DllImport("user32.dll")] public static extern bool SetForegroundWindow(System.IntPtr h);
    [DllImport("user32.dll")] public static extern void keybd_event(byte v, byte s, uint f, System.UIntPtr e);
    [DllImport("user32.dll")] public static extern bool SetCursorPos(int x, int y);
    [DllImport("user32.dll")] public static extern void mouse_event(uint f, uint x, uint y, uint d, System.UIntPtr e);
    [DllImport("user32.dll")] public static extern bool GetWindowRect(System.IntPtr h, out RECT r);
    public struct RECT { public int left; public int top; public int right; public int bottom; }
}
"@ -ErrorAction SilentlyContinue

function Send-Key {
    param(
        [Parameter(Mandatory=$true)][byte]$VirtualKey,
        [int]$SettleMilliseconds = 700
    )
    [Wc02TreeInput]::keybd_event($VirtualKey, 0, 0, [System.UIntPtr]::Zero)
    Start-Sleep -Milliseconds 80
    [Wc02TreeInput]::keybd_event($VirtualKey, 0, 2, [System.UIntPtr]::Zero)
    Start-Sleep -Milliseconds $SettleMilliseconds
}

function Get-OpenCount {
    param($State)
    if ($null -eq $State.open) { return 0 }
    return @($State.open).Count
}

function Test-Open {
    param($State, [string]$Id)
    if ($null -eq $State.open) { return $false }
    return @($State.open) -contains $Id
}

function Find-ControlByName {
    param(
        [Parameter(Mandatory=$true)][System.Windows.Automation.AutomationElement]$Root,
        [Parameter(Mandatory=$true)][System.Windows.Automation.ControlType]$ControlType,
        [Parameter(Mandatory=$true)][string]$Name
    )
    $condition = New-Object System.Windows.Automation.PropertyCondition(
        [System.Windows.Automation.AutomationElement]::ControlTypeProperty,
        $ControlType
    )
    $elements = $Root.FindAll([System.Windows.Automation.TreeScope]::Subtree, $condition)
    foreach ($element in $elements) {
        if ($element.Current.Name -eq $Name) { return $element }
    }
    return $null
}

function Capture-FixtureWindow {
    param(
        [Parameter(Mandatory=$true)][System.IntPtr]$Hwnd,
        [Parameter(Mandatory=$true)][string]$Path
    )
    $element = [System.Windows.Automation.AutomationElement]::FromHandle($Hwnd)
    if (-not $element) { throw 'fixture window automation element unavailable' }
    $rect = $element.Current.BoundingRectangle
    $width = [int]$rect.Width
    $height = [int]$rect.Height
    if ($width -lt 100 -or $height -lt 100) {
        throw "fixture window rectangle is unusable: ${width}x${height}"
    }
    $dpiSample = Get-Wc02WindowDpi $Hwnd
    $bitmap = New-Object System.Drawing.Bitmap($width, $height)
    $graphics = [System.Drawing.Graphics]::FromImage($bitmap)
    $graphics.CopyFromScreen([int]$rect.Left, [int]$rect.Top, 0, 0, $bitmap.Size)

    $total = 0
    $background = 0
    $dark = 0
    for ($x = 0; $x -lt $width; $x += 4) {
        for ($y = 0; $y -lt $height; $y += 4) {
            $color = $bitmap.GetPixel($x, $y)
            $total++
            if ($color.R -eq 0xF5 -and $color.G -eq 0xF6 -and $color.B -eq 0xF8) { $background++ }
            if ($color.R -lt 100 -and $color.G -lt 110 -and $color.B -lt 120) { $dark++ }
        }
    }
    $bitmap.Save($Path, [System.Drawing.Imaging.ImageFormat]::Png)
    $graphics.Dispose()
    $bitmap.Dispose()
    return @{
        DpiSample = $dpiSample
        Width = $width
        Height = $height
        BackgroundPct = 100.0 * $background / $total
        DarkPct = 100.0 * $dark / $total
    }
}

if (-not (Test-Path $Exe)) {
    Write-Output "FAIL: desktop binary missing at $Exe; run cargo build -p wcleaner-desktop"
    exit 1
}
$captureParent = Split-Path -Parent $CapturePath
if ($captureParent -and -not (Test-Path $captureParent)) {
    New-Item -ItemType Directory -Path $captureParent -Force | Out-Null
}

$statePath = Join-Path $env:TEMP 'wcleaner-tree-state.jsonl'
Remove-Item $statePath -Force -ErrorAction SilentlyContinue

$oldLocalAppData = $env:LOCALAPPDATA
$oldRenderer = $env:ZGX_RENDERER
$isolatedLocalAppData = Join-Path $env:TEMP ('wcleaner-wc02-tree-localappdata-' + [guid]::NewGuid().ToString('N'))
New-Item -ItemType Directory -Path $isolatedLocalAppData -Force | Out-Null

$proc = $null
try {
    $env:LOCALAPPDATA = $isolatedLocalAppData
    Remove-Item Env:ZGX_RENDERER -ErrorAction SilentlyContinue
    $proc = Start-Process $Exe -ArgumentList '--fixture-tree' -PassThru
    $env:LOCALAPPDATA = $oldLocalAppData
    if ($null -ne $oldRenderer) { $env:ZGX_RENDERER = $oldRenderer }

    $hwnd = [System.IntPtr]::Zero
    for ($i = 0; $i -lt 50; $i++) {
        Start-Sleep -Milliseconds 250
        $live = Get-Process -Id $proc.Id -ErrorAction SilentlyContinue
        if (-not $live) { break }
        if ($live.MainWindowHandle -ne 0) {
            $hwnd = $live.MainWindowHandle
            break
        }
    }
    if ($hwnd -eq [System.IntPtr]::Zero) {
        Write-Output 'FAIL: fixture-tree window did not appear'
        exit 1
    }

    # zgx briefly reports a tiny startup rectangle before the real window is
    # laid out. Wait for stable usable geometry before focusing, clicking, or
    # capturing; otherwise the first row is outside the miniature rectangle.
    $usableGeometry = $false
    for ($i = 0; $i -lt 40; $i++) {
        $element = [System.Windows.Automation.AutomationElement]::FromHandle($hwnd)
        if ($element) {
            $bounds = $element.Current.BoundingRectangle
            if ($bounds.Width -ge 500 -and $bounds.Height -ge 300) {
                $usableGeometry = $true
                break
            }
        }
        Start-Sleep -Milliseconds 250
    }
    if (-not $usableGeometry) {
        Write-Output 'FAIL: fixture-tree window never reached usable geometry'
        exit 1
    }

    Confirm-Wc02WindowDpi (Get-Wc02WindowDpi $hwnd) $ExpectedDpi | Out-Null
    [Wc02TreeInput]::SetForegroundWindow($hwnd) | Out-Null
    Start-Sleep -Milliseconds 400
    $rect = New-Object Wc02TreeInput+RECT
    [Wc02TreeInput]::GetWindowRect($hwnd, [ref]$rect) | Out-Null

    # Pointer input is used only to give the tree genuine keyboard focus at its
    # first row. Every semantic transition after that is keyboard-driven.
    [Wc02TreeInput]::SetCursorPos([int]($rect.left + 80), [int]($rect.top + 105)) | Out-Null
    Start-Sleep -Milliseconds 120
    [Wc02TreeInput]::mouse_event(2, 0, 0, 0, [System.UIntPtr]::Zero)
    Start-Sleep -Milliseconds 90
    [Wc02TreeInput]::mouse_event(4, 0, 0, 0, [System.UIntPtr]::Zero)
    Start-Sleep -Milliseconds 500

    Send-Key 0x27 700  # Right: open System Tools
    Send-Key 0x27 700  # Right: move into its first child
    Send-Key 0x23 700  # End: jump to the last visible row
    Send-Key 0x55 700  # U typeahead: User Applications
    Send-Key 0x27 700  # Right: open User Applications
    Send-Key 0x24 700  # Home: return to the first row
    Send-Key 0x09 850  # Tab: first batch checkbox
    Send-Key 0x20 850  # Space: check it
    Send-Key 0x09 850  # Tab: second batch checkbox
    Send-Key 0x20 850  # Space: check it

    $captureMetrics = Capture-FixtureWindow -Hwnd $hwnd -Path $CapturePath

    # The journal proves input reached application state; UIA independently
    # proves those states cross the assistive-technology boundary as real
    # tree/checkbox semantics rather than remaining internal implementation.
    $uiaRoot = [System.Windows.Automation.AutomationElement]::FromHandle($hwnd)
    $systemCheckbox = Find-ControlByName $uiaRoot ([System.Windows.Automation.ControlType]::CheckBox) 'System Tools batch'
    $userCheckbox = Find-ControlByName $uiaRoot ([System.Windows.Automation.ControlType]::CheckBox) 'User Applications batch'
    $driversCheckbox = Find-ControlByName $uiaRoot ([System.Windows.Automation.ControlType]::CheckBox) 'Drivers batch'
    $systemTreeItem = Find-ControlByName $uiaRoot ([System.Windows.Automation.ControlType]::TreeItem) 'System Tools'
    $userTreeItem = Find-ControlByName $uiaRoot ([System.Windows.Automation.ControlType]::TreeItem) 'User Applications'
    $uiaFailures = @()
    if (-not $systemCheckbox -or -not $userCheckbox -or -not $driversCheckbox) {
        $uiaFailures += 'one or more batch checkboxes are missing from UIA'
    } else {
        $systemToggle = $systemCheckbox.GetCurrentPattern([System.Windows.Automation.TogglePattern]::Pattern).Current.ToggleState
        $userToggle = $userCheckbox.GetCurrentPattern([System.Windows.Automation.TogglePattern]::Pattern).Current.ToggleState
        $driversToggle = $driversCheckbox.GetCurrentPattern([System.Windows.Automation.TogglePattern]::Pattern).Current.ToggleState
        if ($systemToggle -ne [System.Windows.Automation.ToggleState]::On) { $uiaFailures += "System Tools checkbox UIA toggle state is $systemToggle" }
        if ($userToggle -ne [System.Windows.Automation.ToggleState]::On) { $uiaFailures += "User Applications checkbox UIA toggle state is $userToggle" }
        if ($driversToggle -ne [System.Windows.Automation.ToggleState]::Off) { $uiaFailures += "Drivers checkbox UIA toggle state is $driversToggle" }
    }
    if (-not $systemTreeItem -or -not $userTreeItem) {
        $uiaFailures += 'one or more exercised parent tree items are missing from UIA'
    } else {
        $systemExpand = $systemTreeItem.GetCurrentPattern([System.Windows.Automation.ExpandCollapsePattern]::Pattern).Current.ExpandCollapseState
        $userExpand = $userTreeItem.GetCurrentPattern([System.Windows.Automation.ExpandCollapsePattern]::Pattern).Current.ExpandCollapseState
        if ($systemExpand -ne [System.Windows.Automation.ExpandCollapseState]::Expanded) { $uiaFailures += "System Tools tree item UIA state is $systemExpand" }
        if ($userExpand -ne [System.Windows.Automation.ExpandCollapseState]::Expanded) { $uiaFailures += "User Applications tree item UIA state is $userExpand" }
        $selectionPattern = $systemTreeItem.GetCurrentPattern([System.Windows.Automation.SelectionItemPattern]::Pattern)
        if (-not $selectionPattern.Current.IsSelected) { $uiaFailures += 'System Tools tree item is not exposed as selected in UIA' }
    }
    foreach ($uiaFailure in $uiaFailures) { Write-Output "UIA observation: $uiaFailure" }

    Start-Sleep -Milliseconds 700

    if (-not (Test-Path $statePath)) {
        Write-Output 'FAIL: fixture state journal was not written'
        exit 1
    }

    $milestones = @(
        { param($s) $s.selected -eq 'system-tools' -and (Get-OpenCount $s) -eq 0 },
        { param($s) $s.selected -eq 'system-tools' -and (Test-Open $s 'system-tools') },
        { param($s) $s.selected -eq 'tool-0' -and (Test-Open $s 'system-tools') },
        { param($s) $s.selected -eq 'orphans' },
        { param($s) $s.selected -eq 'user-apps' -and -not (Test-Open $s 'user-apps') },
        { param($s) $s.selected -eq 'user-apps' -and (Test-Open $s 'user-apps') },
        { param($s) $s.selected -eq 'system-tools' },
        { param($s) $s.checked.'system-tools' -eq $true },
        { param($s) $s.checked.'user-apps' -eq $true }
    )
    $milestoneIndex = 0
    $states = @()
    foreach ($line in Get-Content $statePath) {
        if ([string]::IsNullOrWhiteSpace($line)) { continue }
        try {
            $state = $line | ConvertFrom-Json
        } catch {
            continue
        }
        $states += $state
        if ($milestoneIndex -lt $milestones.Count -and (& ($milestones[$milestoneIndex]) $state)) {
            Write-Output "transition $($milestoneIndex + 1)/$($milestones.Count) observed at journal sequence $($state.seq)"
            $milestoneIndex++
        }
    }

    if ($states.Count -eq 0) {
        Write-Output 'FAIL: fixture state journal contained no parseable states'
        exit 1
    }

    $finalState = $states[-1]
    $failures = @($uiaFailures)
    if ($milestoneIndex -ne $milestones.Count) {
        $failures += "only $milestoneIndex of $($milestones.Count) ordered keyboard/check transitions were observed"
    }
    if (-not $finalState.checked.'system-tools' -or -not $finalState.checked.'user-apps') {
        $failures += 'final checkbox state does not have System Tools and User Applications checked'
    }
    if (-not (Test-Open $finalState 'system-tools') -or -not (Test-Open $finalState 'user-apps')) {
        $failures += 'final tree state does not have both exercised parent nodes open'
    }
    if ($captureMetrics.BackgroundPct -lt 70.0) {
        $failures += "painted fixture background coverage too low: $($captureMetrics.BackgroundPct.ToString('0.00'))%"
    }
    if ($captureMetrics.DarkPct -lt 0.05) {
        $failures += "painted fixture text/control ink coverage too low: $($captureMetrics.DarkPct.ToString('0.000'))%"
    }

    Write-Output "capture: $CapturePath"
    Write-Output (Confirm-Wc02WindowDpi $captureMetrics.DpiSample $ExpectedDpi)
    Write-Output ("window: {0}x{1}; painted background {2}%; dark text/control ink {3}%" -f
        $captureMetrics.Width, $captureMetrics.Height,
        $captureMetrics.BackgroundPct.ToString('0.00'), $captureMetrics.DarkPct.ToString('0.000'))
    Write-Output "fixture state journal: $statePath"

    if ($failures.Count -eq 0) {
        Write-Output 'RESULT WC-02 checked-tree keyboard and visible-rendering validation passed'
        exit 0
    }
    foreach ($failure in $failures) { Write-Output "FAIL: $failure" }
    exit 1
} finally {
    $env:LOCALAPPDATA = $oldLocalAppData
    if ($null -ne $oldRenderer) { $env:ZGX_RENDERER = $oldRenderer }
    if ($proc -and -not $proc.HasExited) {
        Stop-Process -Id $proc.Id -Force -ErrorAction SilentlyContinue
    }
    Remove-Item $isolatedLocalAppData -Recurse -Force -ErrorAction SilentlyContinue
}
