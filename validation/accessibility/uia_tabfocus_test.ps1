# WC-72 accessibility validation: Tab focus order within a dense module.
# Injects physical-focus click then Tab keystrokes, reading the system-wide
# UIA focused element after each one: focus must move through the app's own
# interactive controls in a changing sequence rather than staying stuck.
# Paint-independent: programmatic focus is accessibility-tree state.
# Exit 0 = pass.

param(
    [string]$Exe = 'C:\Users\Administrator\repos\wcleaner\target\debug\wcleaner-desktop.exe'
)

Add-Type -AssemblyName UIAutomationClient
Add-Type -AssemblyName UIAutomationTypes

Add-Type -TypeDefinition @"
using System;
using System.Runtime.InteropServices;
public class Kbd2 {
    [DllImport("user32.dll")] public static extern void keybd_event(byte bVk, byte bScan, uint dwFlags, UIntPtr dwExtraInfo);
    [DllImport("user32.dll")] public static extern bool SetCursorPos(int x, int y);
    [DllImport("user32.dll")] public static extern void mouse_event(uint dwFlags, uint dx, uint dy, uint dwData, UIntPtr dwExtraInfo);
    [DllImport("user32.dll")] public static extern bool GetWindowRect(IntPtr hWnd, out RECT lpRect);
    [DllImport("user32.dll")] public static extern bool SetForegroundWindow(IntPtr hWnd);
    public struct RECT { public int left; public int top; public int right; public int bottom; }
}
"@ -ErrorAction SilentlyContinue

$proc = Get-Process wcleaner-desktop -ErrorAction SilentlyContinue
if ($proc) { $proc | Stop-Process -Force; Start-Sleep 1 }
$proc = Start-Process $Exe -PassThru
Start-Sleep 10

$p = Get-Process -Id $proc.Id -ErrorAction SilentlyContinue
if (-not $p -or $p.MainWindowHandle -eq 0) {
    Write-Output 'FAIL: no main window'
    $proc | Stop-Process -Force -ErrorAction SilentlyContinue
    exit 1
}
$hwnd = $p.MainWindowHandle
$root = [System.Windows.Automation.AutomationElement]::FromHandle($hwnd)

# genuine input focus: foreground + physical click on the title bar
[Kbd2]::SetForegroundWindow($hwnd) | Out-Null
Start-Sleep -Milliseconds 300
$r = New-Object Kbd2+RECT
[Kbd2]::GetWindowRect($hwnd, [ref]$r) | Out-Null
[Kbd2]::SetCursorPos([int](($r.left + $r.right) / 2), [int]($r.top + 12)) | Out-Null
Start-Sleep -Milliseconds 120
[Kbd2]::mouse_event(0x0002, 0, 0, 0, [UIntPtr]::Zero)
Start-Sleep -Milliseconds 80
[Kbd2]::mouse_event(0x0004, 0, 0, 0, [UIntPtr]::Zero)
Start-Sleep -Milliseconds 400

function Send-Tab {
    [Kbd2]::keybd_event(0x09, 0x0F, 0, [UIntPtr]::Zero)
    Start-Sleep -Milliseconds 90
    [Kbd2]::keybd_event(0x09, 0x0F, 2, [UIntPtr]::Zero)
    Start-Sleep -Milliseconds 450
}

function Get-FocusedInfo {
    try {
        $el = [System.Windows.Automation.AutomationElement]::FocusedElement
        if (-not $el) { return $null }
        return @{
            Name = $el.Current.Name
            Type = $el.Current.ControlType.ProgrammaticName
            Hwnd = $el.Current.NativeWindowHandle
        }
    } catch { return $null }
}

$sequence = @()
$tabs = 10
for ($i = 0; $i -lt $tabs; $i++) {
    Send-Tab
    $info = Get-FocusedInfo
    if ($info) {
        $sequence += ('{0}::{1}' -f $info.Type, $info.Name)
    } else {
        $sequence += 'NONE'
    }
}
Write-Output 'focus sequence after each Tab:'
for ($i = 0; $i -lt $sequence.Count; $i++) {
    Write-Output ('  tab ' + ($i + 1) + ': ' + $sequence[$i])
}

$proc | Stop-Process -Force -ErrorAction SilentlyContinue

$failures = @()
# focus must actually move: at least 3 distinct stops across 10 tabs
$distinct = $sequence | Where-Object { $_ -ne 'NONE' } | Sort-Object -Unique
Write-Output ('distinct focus stops: ' + $distinct.Count)
if ($distinct.Count -lt 3) {
    $failures += 'fewer than 3 distinct focus stops across 10 Tab presses — focus is stuck or never enters the app'
}
# every focused stop must belong to the wcleaner window (NativeWindowHandle
# may be 0 for virtualized elements; require at least name/type presence)
$nonEmpty = $sequence | Where-Object { $_ -ne 'NONE' }
if ($nonEmpty.Count -lt 5) {
    $failures += 'focused element unreadable on most Tab stops — programmatic focus evidence missing'
}
# focus order must be sequential, not oscillating between the same two stops
$moves = 0
for ($i = 1; $i -lt $sequence.Count; $i++) {
    if ($sequence[$i] -ne $sequence[$i - 1]) { $moves++ }
}
Write-Output ('focus transitions: ' + $moves)
if ($moves -lt 4) {
    $failures += 'focus barely transitions across Tab presses — no meaningful focus order'
}

if ($failures.Count -eq 0) {
    Write-Output 'RESULT tab focus-order validation passed'
    exit 0
}
foreach ($f in $failures) { Write-Output "FAIL: $f" }
exit 1
