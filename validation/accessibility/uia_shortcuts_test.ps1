# WC-72 accessibility validation: exact module accelerators through real
# Windows keyboard input. The app runs with an isolated LOCALAPPDATA tree so
# the default English Programs start module is deterministic and no operator
# settings are touched. Navigation, normal close, the wrong-module Ctrl+U
# refusal, and exactly one in-context Ctrl+U arming activation are exercised.
# Ctrl+U is never injected twice in the armed Programs context, so no
# uninstall execution starts. Exit 0 = pass.

param(
    [string]$Exe = 'C:\Users\Administrator\repos\wcleaner\target\debug\wcleaner-desktop.exe'
)

Add-Type -AssemblyName UIAutomationClient
Add-Type -AssemblyName UIAutomationTypes

Add-Type -TypeDefinition @"
using System;
using System.Runtime.InteropServices;
public class ShortcutInput {
    [DllImport("user32.dll")] public static extern void keybd_event(byte bVk, byte bScan, uint dwFlags, UIntPtr dwExtraInfo);
    [DllImport("user32.dll")] public static extern bool SetCursorPos(int x, int y);
    [DllImport("user32.dll")] public static extern void mouse_event(uint dwFlags, uint dx, uint dy, uint dwData, UIntPtr dwExtraInfo);
    [DllImport("user32.dll")] public static extern bool GetWindowRect(IntPtr hWnd, out RECT lpRect);
    [DllImport("user32.dll")] public static extern bool SetForegroundWindow(IntPtr hWnd);
    public struct RECT { public int left; public int top; public int right; public int bottom; }
}
"@ -ErrorAction SilentlyContinue

function Get-TreeText($root) {
    $script:sb = New-Object System.Text.StringBuilder
    function Walk($el, $depth) {
        if (-not $el -or $depth -gt 40) { return }
        try {
            $name = $el.Current.Name
            $ct = $el.Current.ControlType.ProgrammaticName
            if ($name) { [void]$script:sb.Append($ct + '::' + $name + "`n") }
            $children = $el.FindAll([System.Windows.Automation.TreeScope]::Children, [System.Windows.Automation.Condition]::TrueCondition)
            foreach ($c in $children) { Walk $c ($depth + 1) }
        } catch { }
    }
    Walk $root 0
    $script:sb.ToString()
}

function Test-ModuleTitle($root, [string]$title) {
    # A sidebar label can equal the active page heading. Require a real
    # Text element to the right of the Settings nav button, not its label.
    $nav = New-Object System.Windows.Automation.AndCondition(
        (New-Object System.Windows.Automation.PropertyCondition([System.Windows.Automation.AutomationElement]::ControlTypeProperty, [System.Windows.Automation.ControlType]::Button)),
        (New-Object System.Windows.Automation.PropertyCondition([System.Windows.Automation.AutomationElement]::NameProperty, 'Settings'))
    )
    $heading = New-Object System.Windows.Automation.AndCondition(
        (New-Object System.Windows.Automation.PropertyCondition([System.Windows.Automation.AutomationElement]::ControlTypeProperty, [System.Windows.Automation.ControlType]::Text)),
        (New-Object System.Windows.Automation.PropertyCondition([System.Windows.Automation.AutomationElement]::NameProperty, $title))
    )
    for ($attempt = 0; $attempt -lt 5; $attempt++) {
        try {
            $settings = $root.FindFirst([System.Windows.Automation.TreeScope]::Subtree, $nav)
            if ($settings -and $settings.Current.BoundingRectangle.Width -gt 0) {
                $railRight = $settings.Current.BoundingRectangle.Right
                foreach ($item in $root.FindAll([System.Windows.Automation.TreeScope]::Subtree, $heading)) {
                    $rect = $item.Current.BoundingRectangle
                    if ($rect.Width -gt 0 -and $rect.Left -gt $railRight -and -not $item.Current.IsOffscreen) {
                        return $true
                    }
                }
            }
        } catch { }
        Start-Sleep -Milliseconds 250
    }
    return $false
}

function Send-ModifiedKey([bool]$ctrl, [bool]$alt, [byte]$vk, [byte]$scan) {
    if ($ctrl) { [ShortcutInput]::keybd_event(0x11, 0x1D, 0, [UIntPtr]::Zero) }
    if ($alt) { [ShortcutInput]::keybd_event(0x12, 0x38, 0, [UIntPtr]::Zero) }
    Start-Sleep -Milliseconds 40
    [ShortcutInput]::keybd_event($vk, $scan, 0, [UIntPtr]::Zero)
    Start-Sleep -Milliseconds 60
    [ShortcutInput]::keybd_event($vk, $scan, 2, [UIntPtr]::Zero)
    Start-Sleep -Milliseconds 40
    if ($alt) { [ShortcutInput]::keybd_event(0x12, 0x38, 2, [UIntPtr]::Zero) }
    if ($ctrl) { [ShortcutInput]::keybd_event(0x11, 0x1D, 2, [UIntPtr]::Zero) }
    Start-Sleep -Milliseconds 500
}

$isolated = Join-Path $env:TEMP ('wcleaner-shortcut-uia-' + [guid]::NewGuid().ToString('N'))
New-Item -ItemType Directory -Force -Path (Join-Path $isolated 'WCleaner') | Out-Null
$psi = New-Object System.Diagnostics.ProcessStartInfo
$psi.FileName = $Exe
$psi.UseShellExecute = $false
$psi.EnvironmentVariables['LOCALAPPDATA'] = $isolated
$proc = [System.Diagnostics.Process]::Start($psi)

$failures = @()
try {
    Start-Sleep 10
    $p = Get-Process -Id $proc.Id -ErrorAction SilentlyContinue
    if (-not $p -or $p.MainWindowHandle -eq 0) {
        Write-Output 'FAIL: no main window'
        exit 1
    }
    $hwnd = $p.MainWindowHandle
    $root = [System.Windows.Automation.AutomationElement]::FromHandle($hwnd)

    [ShortcutInput]::SetForegroundWindow($hwnd) | Out-Null
    Start-Sleep -Milliseconds 300
    $r = New-Object ShortcutInput+RECT
    [ShortcutInput]::GetWindowRect($hwnd, [ref]$r) | Out-Null
    [ShortcutInput]::SetCursorPos([int](($r.left + $r.right) / 2), [int]($r.top + 12)) | Out-Null
    Start-Sleep -Milliseconds 120
    [ShortcutInput]::mouse_event(0x0002, 0, 0, 0, [UIntPtr]::Zero)
    Start-Sleep -Milliseconds 80
    [ShortcutInput]::mouse_event(0x0004, 0, 0, 0, [UIntPtr]::Zero)
    Start-Sleep -Milliseconds 400

    if (-not (Test-ModuleTitle $root 'Installed Programs')) {
        $failures += 'isolated default session did not start on Programs'
    }

    $cases = @(
        @{ Name = 'Ctrl+1'; Ctrl = $true; Alt = $false; Vk = 0x31; Scan = 0x02; Title = 'Installed Programs' },
        @{ Name = 'Ctrl+2'; Ctrl = $true; Alt = $false; Vk = 0x32; Scan = 0x03; Title = 'Hunter Mode' },
        @{ Name = 'Ctrl+3'; Ctrl = $true; Alt = $false; Vk = 0x33; Scan = 0x04; Title = 'Windows Apps (Store / UWP)' },
        @{ Name = 'Ctrl+4'; Ctrl = $true; Alt = $false; Vk = 0x34; Scan = 0x05; Title = 'Operation History' },
        @{ Name = 'Ctrl+5'; Ctrl = $true; Alt = $false; Vk = 0x35; Scan = 0x06; Title = 'Browser Extensions' },
        @{ Name = 'Ctrl+6'; Ctrl = $true; Alt = $false; Vk = 0x36; Scan = 0x07; Title = 'Browser Privacy Cleaner' },
        @{ Name = 'Ctrl+7'; Ctrl = $true; Alt = $false; Vk = 0x37; Scan = 0x08; Title = 'Backup Manager' },
        @{ Name = 'Ctrl+8'; Ctrl = $true; Alt = $false; Vk = 0x38; Scan = 0x09; Title = 'Junk Files' },
        @{ Name = 'Ctrl+9'; Ctrl = $true; Alt = $false; Vk = 0x39; Scan = 0x0A; Title = 'Windows Tools' },
        @{ Name = 'Ctrl+0'; Ctrl = $true; Alt = $false; Vk = 0x30; Scan = 0x0B; Title = 'Autoruns' },
        @{ Name = 'Alt+H'; Ctrl = $false; Alt = $true; Vk = 0x48; Scan = 0x23; Title = 'Hunter Mode' },
        @{ Name = 'Alt+W'; Ctrl = $false; Alt = $true; Vk = 0x57; Scan = 0x11; Title = 'Windows Apps (Store / UWP)' },
        @{ Name = 'Alt+R'; Ctrl = $false; Alt = $true; Vk = 0x52; Scan = 0x13; Title = 'Browser Extensions' },
        @{ Name = 'Alt+A'; Ctrl = $false; Alt = $true; Vk = 0x41; Scan = 0x1E; Title = 'Autoruns' },
        @{ Name = 'Alt+J'; Ctrl = $false; Alt = $true; Vk = 0x4A; Scan = 0x24; Title = 'Junk Files' },
        @{ Name = 'Alt+T'; Ctrl = $false; Alt = $true; Vk = 0x54; Scan = 0x14; Title = 'Windows Tools' },
        @{ Name = 'Alt+B'; Ctrl = $false; Alt = $true; Vk = 0x42; Scan = 0x30; Title = 'Backup Manager' },
        @{ Name = 'Ctrl+Alt+T'; Ctrl = $true; Alt = $true; Vk = 0x54; Scan = 0x14; Title = 'Installation Trace Logs' },
        @{ Name = 'Alt+O'; Ctrl = $false; Alt = $true; Vk = 0x4F; Scan = 0x18; Title = 'Settings' }
    )

    foreach ($case in $cases) {
        Send-ModifiedKey $case.Ctrl $case.Alt ([byte]$case.Vk) ([byte]$case.Scan)
        if (Test-ModuleTitle $root $case.Title) {
            Write-Output ($case.Name + ' -> ' + $case.Title + ': yes')
        } else {
            Write-Output ($case.Name + ' -> ' + $case.Title + ': NO')
            $failures += ($case.Name + ' did not expose the ' + $case.Title + ' module title in UIA')
        }
    }

    if (-not (Test-ModuleTitle $root 'Settings')) {
        throw 'Settings was not active; refusing to send the wrong-module uninstall probe.'
    }
    Send-ModifiedKey $true $false 0x55 0x16
    $wrongModuleStatus = $false
    $wrongModuleArmed = $false
    for ($attempt = 0; $attempt -lt 6; $attempt++) {
        $tree = Get-TreeText $root
        if ($tree.Contains('Ctrl+U uninstall is available only while the Programs module is active.')) {
            $wrongModuleStatus = $true
        }
        if ([regex]::IsMatch($tree, "(?m)^ControlType\.Button::Confirm uninstall`r?$") -or
            [regex]::IsMatch($tree, "(?m)^ControlType\.Text::Uninstall armed for .+; press Ctrl\+U again to confirm\.`r?$")) {
            $wrongModuleArmed = $true
        }
        if ($wrongModuleStatus -or $wrongModuleArmed) { break }
        Start-Sleep -Milliseconds 250
    }
    Write-Output ('Ctrl+U outside Programs refuses contextually: ' + $(if ($wrongModuleStatus) { 'yes' } else { 'NO' }))
    if (-not $wrongModuleStatus) {
        $failures += 'Ctrl+U outside Programs did not expose the contextual refusal status'
    }
    if ($wrongModuleArmed) {
        $failures += 'Ctrl+U outside Programs armed a Programs uninstall target'
    }

    Send-ModifiedKey $false $true 0x55 0x16
    $programsVisible = Test-ModuleTitle $root 'Installed Programs'
    if ($programsVisible) {
        Write-Output 'Alt+U -> Programs: yes'
    } else {
        Write-Output 'Alt+U -> Programs: NO'
        $failures += 'Alt+U did not expose the Programs module title in UIA'
    }

    if ($programsVisible -and $wrongModuleStatus -and -not $wrongModuleArmed) {
        Send-ModifiedKey $true $false 0x55 0x16
        $uninstallArmed = $false
        for ($attempt = 0; $attempt -lt 6; $attempt++) {
            $tree = Get-TreeText $root
            if ([regex]::IsMatch($tree, "(?m)^ControlType\.Button::Confirm uninstall`r?$") -or
                [regex]::IsMatch($tree, "(?m)^ControlType\.Text::Uninstall armed for .+; press Ctrl\+U again to confirm\.`r?$")) {
                $uninstallArmed = $true
                break
            }
            Start-Sleep -Milliseconds 250
        }
        Write-Output ('Ctrl+U first activation arms without executing: ' + $(if ($uninstallArmed) { 'yes' } else { 'NO' }))
        if (-not $uninstallArmed) {
            $failures += 'one Ctrl+U activation did not expose the Confirm uninstall armed state'
        }
    }

    Send-ModifiedKey $false $true 0x58 0x2D
    $closed = $proc.WaitForExit(5000)
    Write-Output ('Alt+X close exits process: ' + $(if ($closed) { 'yes' } else { 'NO' }))
    if (-not $closed) {
        $failures += 'Alt+X did not close the application through the normal close path'
    }
} finally {
    if (-not $proc.HasExited) {
        $proc | Stop-Process -Force -ErrorAction SilentlyContinue
    }
    Remove-Item -Recurse -Force $isolated -ErrorAction SilentlyContinue
}

if ($failures.Count -eq 0) {
    Write-Output 'RESULT module keyboard-accelerator validation passed'
    exit 0
}
foreach ($failure in $failures) { Write-Output "FAIL: $failure" }
exit 1
