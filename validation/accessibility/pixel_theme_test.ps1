# WC-72 validation: live manual theme changes repaint the desktop shell.
# The app runs in an isolated LOCALAPPDATA tree with the GPU presentation path
# made explicit (the path that presents through the Microsoft Basic Render
# Driver on the validation VM). Settings changes are invoked through real
# accessible controls; no operator settings are read or written. Exit 0 = pass.

param(
    [string]$Exe = 'C:\Users\Administrator\repos\wcleaner\target\debug\wcleaner-desktop.exe'
)

Add-Type -AssemblyName UIAutomationClient
Add-Type -AssemblyName UIAutomationTypes
Add-Type -AssemblyName System.Drawing

$isolated = Join-Path $env:TEMP ('wcleaner-theme-pixels-' + [guid]::NewGuid().ToString('N'))
New-Item -ItemType Directory -Force -Path (Join-Path $isolated 'WCleaner') | Out-Null
$proc = $null
$failures = @()

function Get-Root($procId) {
    $p = Get-Process -Id $procId -ErrorAction SilentlyContinue
    if (-not $p -or $p.MainWindowHandle -eq 0) { return $null }
    return [System.Windows.Automation.AutomationElement]::FromHandle($p.MainWindowHandle)
}

function Find-NamedButton($rootEl, [string]$name) {
    if (-not $rootEl) { return $null }
    $cond = New-Object System.Windows.Automation.AndCondition(
        (New-Object System.Windows.Automation.PropertyCondition([System.Windows.Automation.AutomationElement]::ControlTypeProperty, [System.Windows.Automation.ControlType]::Button)),
        (New-Object System.Windows.Automation.PropertyCondition([System.Windows.Automation.AutomationElement]::NameProperty, $name))
    )
    return $rootEl.FindFirst([System.Windows.Automation.TreeScope]::Subtree, $cond)
}

function Invoke-Named($rootEl, [string]$name, [int]$timeoutMs = 5000) {
    $deadline = [Diagnostics.Stopwatch]::StartNew()
    while ($deadline.ElapsedMilliseconds -lt $timeoutMs) {
        $el = Find-NamedButton $rootEl $name
        if ($el) {
            try {
                $el.GetCurrentPattern([System.Windows.Automation.InvokePattern]::Pattern).Invoke()
                return $true
            } catch { }
        }
        Start-Sleep -Milliseconds 200
    }
    return $false
}

function Capture-Palette($win) {
    $wr = $win.Current.BoundingRectangle
    $w = [int]$wr.Width
    $h = [int]$wr.Height
    if ($w -le 0 -or $h -le 0) { return $null }
    $bmp = New-Object System.Drawing.Bitmap($w, $h)
    $g = [System.Drawing.Graphics]::FromImage($bmp)
    try {
        $g.CopyFromScreen([int]$wr.Left, [int]$wr.Top, 0, 0, $bmp.Size)
        $hist = @{}
        $total = 0
        for ($x = 0; $x -lt $w; $x += 6) {
            for ($y = 0; $y -lt $h; $y += 6) {
                $c = $bmp.GetPixel($x, $y)
                $key = $c.R.ToString('X2') + $c.G.ToString('X2') + $c.B.ToString('X2')
                if ($hist.ContainsKey($key)) { $hist[$key]++ } else { $hist[$key] = 1 }
                $total++
            }
        }
        return @{
            Histogram = $hist
            Total = $total
            Width = $w
            Height = $h
        }
    } finally {
        $g.Dispose()
        $bmp.Dispose()
    }
}

function Palette-Percent($capture, [string[]]$hex) {
    if (-not $capture -or $capture.Total -eq 0) { return 0.0 }
    $count = 0
    foreach ($color in $hex) {
        if ($capture.Histogram.ContainsKey($color)) { $count += $capture.Histogram[$color] }
    }
    return [math]::Round(100.0 * $count / $capture.Total, 1)
}

function Wait-ThemePalette($win, [string[]]$contentHex, [string]$navHex, [double]$contentMinimum, [double]$navMinimum, [int]$timeoutMs = 8000) {
    $deadline = [Diagnostics.Stopwatch]::StartNew()
    $last = $null
    # Precision splits the content area between canvas and cards. The
    # high-contrast rail and canvas are both black: also require its distinct
    # card colour, so a blank black frame can never satisfy both checks.
    while ($deadline.ElapsedMilliseconds -lt $timeoutMs) {
        $last = Capture-Palette $win
        $content = Palette-Percent $last $contentHex
        $nav = Palette-Percent $last $navHex
        $surfaceVisible = $navHex -ne '000000' -or (Palette-Percent $last '0A0A0A') -ge 1.5
        if ($content -ge $contentMinimum -and $nav -ge $navMinimum -and $surfaceVisible) {
            return @{
                Capture = $last
                ContentPercent = $content
                NavPercent = $nav
                Passed = $true
            }
        }
        Start-Sleep -Milliseconds 350
    }
    return @{
        Capture = $last
        ContentPercent = (Palette-Percent $last $contentHex)
        NavPercent = (Palette-Percent $last $navHex)
        Passed = $false
    }
}

function Require-Theme($rootEl, [string]$buttonName, [string[]]$contentHex, [string]$navHex, [string]$evidence) {
    if (-not (Invoke-Named $rootEl $buttonName)) {
        $script:failures += "$buttonName button not present/invokable"
        return
    }
    $result = Wait-ThemePalette $rootEl $contentHex $navHex 15.0 1.5
    Write-Output ("$evidence repaint: content=" + $result.ContentPercent + '% nav=' + $result.NavPercent + '%')
    if (-not $result.Passed) {
        $script:failures += "$evidence did not repaint to the expected palette"
    }
}

try {
    $psi = New-Object System.Diagnostics.ProcessStartInfo
    $psi.FileName = $Exe
    $psi.UseShellExecute = $false
    $psi.EnvironmentVariables['LOCALAPPDATA'] = $isolated
    $psi.EnvironmentVariables['ZGX_RENDERER'] = 'gpu'
    $proc = [System.Diagnostics.Process]::Start($psi)

    $root = $null
    for ($attempt = 0; $attempt -lt 40 -and -not $root; $attempt++) {
        Start-Sleep -Milliseconds 250
        $root = Get-Root $proc.Id
    }
    if (-not $root) {
        Write-Output 'FAIL: no main window'
        exit 1
    }

    $initial = Wait-ThemePalette $root @('0B0E14', '141923') '0F131B' 15.0 1.5
    Write-Output ("initial dark paint: content=" + $initial.ContentPercent + '% nav=' + $initial.NavPercent + '%')
    if (-not $initial.Passed) {
        $failures += 'initial dark theme did not present the expected palette'
    }

    if (-not (Invoke-Named $root 'Settings')) {
        $failures += 'Settings nav button not invokable'
    } elseif (-not (Find-NamedButton $root 'Theme: Light')) {
        Start-Sleep -Milliseconds 1000
        if (-not (Find-NamedButton $root 'Theme: Light')) {
            $failures += 'settings module did not expose the light theme control'
        }
    }

    Require-Theme $root 'Theme: Light' @('F5F7FA', 'FFFFFF') 'EDF1F6' 'light theme'
    Require-Theme $root 'Theme: High contrast' @('000000', '0A0A0A') '000000' 'high-contrast theme'
    Require-Theme $root 'Theme: Dark' @('0B0E14', '141923') '0F131B' 'dark theme round-trip'

    if ($failures.Count -eq 0) {
        Write-Output 'RESULT live theme repaint validation passed'
        exit 0
    }
    foreach ($failure in $failures) { Write-Output "FAIL: $failure" }
    exit 1
} finally {
    if ($proc -and -not $proc.HasExited) {
        try {
            [void]$proc.CloseMainWindow()
            if (-not $proc.WaitForExit(3000)) {
                $proc.Kill()
                [void]$proc.WaitForExit(2000)
            }
        } catch {
            try { $proc.Kill() } catch { }
        }
    }
    Remove-Item -Recurse -Force $isolated -ErrorAction SilentlyContinue
}
