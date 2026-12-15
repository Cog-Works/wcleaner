# WC-72 accessibility validation: real screen-reader transaction.
# NVDA 2024.4 portable runs with debug logging; the harness launches the
# shell, gives it genuine input focus, injects Tab keystrokes, and requires
# NVDA's speech log to narrate the WCleaner window and its navigation
# buttons with correct names and control-type roles. This is an actual
# screen reader consuming the accessibility tree, not a UIA inspection
# substitute. Exit 0 = pass.
#
# Prerequisites: NVDA portable at C:\WC20Lab\nvda\app (see README). The
# validation machine has no audio device; NVDA still generates full speech
# sequences and logs them at debug level even though nothing is audible.

param(
    [string]$Exe = 'C:\Users\Administrator\repos\wcleaner\target\debug\wcleaner-desktop.exe',
    [string]$NvdaExe = 'C:\WC20Lab\nvda\app\nvda_noUIAccess.exe'
)

Add-Type -AssemblyName UIAutomationClient

Add-Type -TypeDefinition @"
using System;
using System.Runtime.InteropServices;
public class SrInput {
    [DllImport("user32.dll")] public static extern bool SetForegroundWindow(IntPtr h);
    [DllImport("user32.dll")] public static extern void keybd_event(byte v, byte s, uint f, UIntPtr e);
    [DllImport("user32.dll")] public static extern bool SetCursorPos(int x, int y);
    [DllImport("user32.dll")] public static extern void mouse_event(uint f, uint x, uint y, uint d, UIntPtr e);
    [DllImport("user32.dll")] public static extern bool GetWindowRect(IntPtr h, out RECT r);
    public struct RECT { public int left; public int top; public int right; public int bottom; }
}
"@ -ErrorAction SilentlyContinue

if (-not (Test-Path $NvdaExe)) {
    Write-Output "SKIP: NVDA portable not present at $NvdaExe"
    exit 2
}

$log = Join-Path $env:TEMP 'nvda.log'

# fresh NVDA with speech-visible debug logging
Get-Process nvda_noUIAccess -ErrorAction SilentlyContinue | Stop-Process -Force -ErrorAction SilentlyContinue
Start-Sleep 2
Remove-Item $log -Force -ErrorAction SilentlyContinue
Start-Process $NvdaExe -ArgumentList '--disable-addons','--log-level=10','--debug-logging'
Start-Sleep 10
if (-not (Get-Process nvda_noUIAccess -ErrorAction SilentlyContinue)) {
    Write-Output 'FAIL: NVDA did not start'
    exit 1
}

try {
    Get-Process wcleaner-desktop -ErrorAction SilentlyContinue | Stop-Process -Force
    Start-Sleep 1
    $app = Start-Process $Exe -PassThru
    Start-Sleep 9
    $hwnd = (Get-Process -Id $app.Id -ErrorAction SilentlyContinue).MainWindowHandle
    if (-not $hwnd -or $hwnd -eq 0) {
        Write-Output 'FAIL: no main window'
        exit 1
    }

    # genuine input focus, then five Tab presses across the navigation
    [SrInput]::SetForegroundWindow($hwnd) | Out-Null
    Start-Sleep -Milliseconds 400
    $r = New-Object SrInput+RECT
    [SrInput]::GetWindowRect($hwnd, [ref]$r) | Out-Null
    [SrInput]::SetCursorPos([int](($r.left + $r.right) / 2), [int]($r.top + 12)) | Out-Null
    Start-Sleep -Milliseconds 150
    [SrInput]::mouse_event(2, 0, 0, 0, [UIntPtr]::Zero)
    Start-Sleep -Milliseconds 100
    [SrInput]::mouse_event(4, 0, 0, 0, [UIntPtr]::Zero)
    Start-Sleep -Milliseconds 800
    for ($i = 0; $i -lt 5; $i++) {
        [SrInput]::keybd_event(0x09, 0x0F, 0, [UIntPtr]::Zero)
        Start-Sleep -Milliseconds 90
        [SrInput]::keybd_event(0x09, 0x0F, 2, [UIntPtr]::Zero)
        Start-Sleep -Milliseconds 1100
    }
    Start-Sleep 2
    Get-Process wcleaner-desktop -ErrorAction SilentlyContinue | Stop-Process -Force

    $speech = Select-String -Path $log -Pattern 'Speaking' | ForEach-Object { $_.Line }
    Write-Output ('nvda speech sequences: ' + $speech.Count)

    $failures = @()
    if (-not ($speech | Where-Object { $_ -match "'WCleaner', 'window'" })) {
        $failures += 'NVDA never announced the WCleaner window'
    }
    $expectedButtons = @('Programs', 'Hunter', 'Windows apps')
    foreach ($name in $expectedButtons) {
        if (-not ($speech | Where-Object { $_ -match [regex]::Escape("'$name', 'button'") })) {
            $failures += "NVDA never narrated nav control '$name' as a button"
        }
    }
    foreach ($line in ($speech | Where-Object { $_ -match 'WCleaner|Programs|Hunter' } | Select-Object -Last 4)) {
        Write-Output ('  log: ' + $line.Substring(0, [Math]::Min(150, $line.Length)))
    }

    if ($failures.Count -eq 0) {
        Write-Output 'RESULT screen-reader transaction validation passed'
        exit 0
    }
    foreach ($f in $failures) { Write-Output "FAIL: $f" }
    exit 1
} finally {
    Get-Process nvda_noUIAccess, wcleaner-desktop -ErrorAction SilentlyContinue | Stop-Process -Force -ErrorAction SilentlyContinue
}
