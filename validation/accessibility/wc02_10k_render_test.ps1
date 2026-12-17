# WC-02 visible rendering evidence: 10k-row virtual inventory.
# Launches the smoke-test inventory fixture through the normal desktop binary,
# captures the painted window while rows are visible, and records frame,
# memory, bounds, and accessibility-set evidence. Read-only: it launches only
# the disposable fixture mode and never changes inventory, registry, or files
# outside the chosen capture path.

param(
    [string]$Exe = 'C:\Users\Administrator\repos\wcleaner\target\debug\wcleaner-desktop.exe',
    [int]$Rows = 10000,
    [string]$CapturePath = (Join-Path $env:TEMP 'wcleaner-wc02-10k-render.png'),
    [ValidateRange(96,192)][int]$ExpectedDpi = 0
)

$ErrorActionPreference = 'Stop'
. (Join-Path $PSScriptRoot 'wc02_window_dpi.ps1')
Add-Type -AssemblyName System.Drawing
Add-Type -AssemblyName UIAutomationClient

Add-Type @'
using System;
using System.Runtime.InteropServices;
public class WcWin32 {
    public struct POINT { public int X; public int Y; }
    [DllImport("user32.dll")] public static extern bool SetWindowPos(IntPtr hWnd, IntPtr hWndInsertAfter, int X, int Y, int cx, int cy, uint uFlags);
    [DllImport("user32.dll")] public static extern IntPtr WindowFromPoint(POINT p);
    [DllImport("user32.dll")] public static extern IntPtr GetAncestor(IntPtr hwnd, uint gaFlags);
}
'@

function Capture-Window {
    param(
        [Parameter(Mandatory=$true)][System.IntPtr]$Hwnd,
        [Parameter(Mandatory=$true)][string]$Path
    )
    $element = [System.Windows.Automation.AutomationElement]::FromHandle($Hwnd)
    if (-not $element) { throw 'window automation element unavailable' }
    $rect = $element.Current.BoundingRectangle
    $width = [int]$rect.Width
    $height = [int]$rect.Height
    if ($width -lt 100 -or $height -lt 100) {
        throw "window rectangle is unusable: ${width}x${height}"
    }

    # Occlusion control: CopyFromScreen reads whatever is topmost at the
    # rectangle, so a passing capture requires the test window itself to be
    # the topmost owner of its own client center. Raise it and verify before
    # capturing; otherwise this attempt is not evidence at all.
    $SWP_NOMOVE = 0x0002; $SWP_NOSIZE = 0x0001; $SWP_SHOWWINDOW = 0x0040
    $HWND_TOPMOST = [System.IntPtr]::new(-1)
    [void][WcWin32]::SetWindowPos($Hwnd, $HWND_TOPMOST, 0, 0, 0, 0, ($SWP_NOMOVE -bor $SWP_NOSIZE -bor $SWP_SHOWWINDOW))
    Start-Sleep -Milliseconds 120
    $center = New-Object WcWin32+POINT
    $center.X = [int]($rect.Left + $width / 2)
    $center.Y = [int]($rect.Top + $height / 2)
    $hit = [WcWin32]::WindowFromPoint($center)
    $GA_ROOT = 2
    $hitRoot = [WcWin32]::GetAncestor($hit, $GA_ROOT)
    if ($hitRoot -ne $Hwnd -and $hit -ne $Hwnd) {
        throw 'window client center is occluded by another topmost window; capture would not be evidence'
    }

    $dpiSample = Get-Wc02WindowDpi $Hwnd
    $bitmap = New-Object System.Drawing.Bitmap($width, $height)
    $graphics = [System.Drawing.Graphics]::FromImage($bitmap)
    $graphics.CopyFromScreen([int]$rect.Left, [int]$rect.Top, 0, 0, $bitmap.Size)

    $histogram = @{}
    $total = 0
    for ($x = 0; $x -lt $width; $x += 6) {
        for ($y = 0; $y -lt $height; $y += 6) {
            $color = $bitmap.GetPixel($x, $y)
            $key = $color.R.ToString('X2') + $color.G.ToString('X2') + $color.B.ToString('X2')
            if ($histogram.ContainsKey($key)) { $histogram[$key]++ } else { $histogram[$key] = 1 }
            $total++
        }
    }

    $contentPct = 0.0
    $navPct = 0.0
    # Default Precision inventory canvas and table surface, not the sidebar.
    foreach ($color in @('0B0E14', '141923')) {
        if ($histogram.ContainsKey($color)) { $contentPct += 100.0 * $histogram[$color] / $total }
    }
    if ($histogram.ContainsKey('0F131B')) { $navPct = 100.0 * $histogram['0F131B'] / $total }

    # Measure light row glyphs in the middle of the dark table only.
    # Exclude the always-visible rail, inspector, toolbar, and bottom tray:
    # an unloaded/empty inventory must not pass on their text or borders.
    $x0 = [int]($width * 0.24)
    $x1 = [int]($width * 0.55)
    $y0 = [int]($height * 0.50)
    $y1 = [int]($height * 0.75)
    $inkTotal = 0
    $inkLight = 0
    for ($x = $x0; $x -lt $x1; $x += 3) {
        for ($y = $y0; $y -lt $y1; $y += 3) {
            $color = $bitmap.GetPixel($x, $y)
            $inkTotal++
            if ($color.R -ge 100 -and $color.G -ge 110 -and $color.B -ge 120) { $inkLight++ }
        }
    }
    $inkPct = 0.0
    if ($inkTotal -gt 0) { $inkPct = 100.0 * $inkLight / $inkTotal }

    $bitmap.Save($Path, [System.Drawing.Imaging.ImageFormat]::Png)
    $graphics.Dispose()
    $bitmap.Dispose()

    return @{
        DpiSample = $dpiSample
        Width = $width
        Height = $height
        ContentPct = $contentPct
        NavPct = $navPct
        InkPct = $inkPct
    }
}

if (-not (Test-Path $Exe)) {
    Write-Output "FAIL: desktop binary missing at $Exe; run cargo build -p wcleaner-desktop"
    exit 1
}
if ($Rows -lt 1000) {
    Write-Output 'FAIL: rows must be at least 1000 for meaningful WC-02 evidence'
    exit 1
}
$captureParent = Split-Path -Parent $CapturePath
if ($captureParent -and -not (Test-Path $captureParent)) {
    New-Item -ItemType Directory -Path $captureParent -Force | Out-Null
}

$stdoutPath = Join-Path $env:TEMP 'wcleaner-wc02-10k-stdout.txt'
$stderrPath = Join-Path $env:TEMP 'wcleaner-wc02-10k-stderr.txt'
Remove-Item $stdoutPath, $stderrPath -Force -ErrorAction SilentlyContinue

$oldLocalAppData = $env:LOCALAPPDATA
$oldRenderer = $env:ZGX_RENDERER
$isolatedLocalAppData = Join-Path $env:TEMP ('wcleaner-wc02-localappdata-' + [guid]::NewGuid().ToString('N'))
New-Item -ItemType Directory -Path $isolatedLocalAppData -Force | Out-Null

$proc = $null
try {
    # Isolating LOCALAPPDATA makes the fixture independent of the operator's
    # persisted language/theme/settings and prevents the harness from writing
    # to the real profile. Removing ZGX_RENDERER proves the app's own default
    # presentation path rather than a harness-forced renderer.
    $env:LOCALAPPDATA = $isolatedLocalAppData
    Remove-Item Env:ZGX_RENDERER -ErrorAction SilentlyContinue
    $arguments = '--smoke-test --fixture-rows=' + $Rows
    $proc = Start-Process $Exe -ArgumentList $arguments -PassThru `
        -RedirectStandardOutput $stdoutPath -RedirectStandardError $stderrPath
    $env:LOCALAPPDATA = $oldLocalAppData
    if ($null -ne $oldRenderer) { $env:ZGX_RENDERER = $oldRenderer }

    $hwnd = [System.IntPtr]::Zero
    for ($i = 0; $i -lt 60; $i++) {
        Start-Sleep -Milliseconds 250
        $live = Get-Process -Id $proc.Id -ErrorAction SilentlyContinue
        if (-not $live) { break }
        if ($live.MainWindowHandle -ne 0) {
            $hwnd = $live.MainWindowHandle
            break
        }
    }
    if ($hwnd -eq [System.IntPtr]::Zero) {
        Write-Output 'FAIL: smoke-test window did not appear'
        exit 1
    }

    # zgx briefly reports a tiny startup rectangle before the real window is
    # laid out. Do not count those startup frames as rendering evidence.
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
        Write-Output 'FAIL: smoke-test window never reached usable geometry'
        exit 1
    }

    $bestMetrics = $null
    $bestTempCapture = Join-Path $env:TEMP 'wcleaner-wc02-10k-best.png'
    Remove-Item $bestTempCapture -Force -ErrorAction SilentlyContinue
    $attemptCapture = Join-Path $env:TEMP 'wcleaner-wc02-10k-attempt.png'
    $persistCapture = Join-Path $env:TEMP 'wcleaner-wc02-10k-persist.png'
    $visibleRows = $false
    $persistentRows = $false

    # The fixture loads asynchronously. Capture repeatedly until an attempt
    # shows visible rows, then prove persistence with a second capture after
    # a settle delay. The saved artifact is always the exact capture the
    # verdict evaluated — never a max-ink composite, because a dark or blank
    # window maximizes the raw ink metric spuriously and previously produced
    # passing verdicts with visually wrong artifacts.
    for ($attempt = 0; $attempt -lt 14; $attempt++) {
        if ($proc.HasExited) { break }
        Start-Sleep -Milliseconds 420
        if ($proc.HasExited) { break }
        Remove-Item $attemptCapture -Force -ErrorAction SilentlyContinue
        try {
            $metrics = Capture-Window -Hwnd $hwnd -Path $attemptCapture
        } catch {
            continue
        }
        if ($metrics.InkPct -ge 0.20 -and $metrics.ContentPct -gt 20.0 -and $metrics.NavPct -gt 2.0) {
            Confirm-Wc02WindowDpi $metrics.DpiSample $ExpectedDpi | Out-Null
            $visibleRows = $true
            # Persistence probe: rows must still be visible after a settle
            # delay, not just in one transient frame.
            Start-Sleep -Milliseconds 800
            if (-not $proc.HasExited) {
                Remove-Item $persistCapture -Force -ErrorAction SilentlyContinue
                try {
                    $persistMetrics = Capture-Window -Hwnd $hwnd -Path $persistCapture
                    if ($persistMetrics.InkPct -ge 0.20 -and $persistMetrics.ContentPct -gt 20.0 -and $persistMetrics.NavPct -gt 2.0) {
                        $persistentRows = $true
                        Copy-Item $persistCapture $bestTempCapture -Force
                        $bestMetrics = $persistMetrics
                    }
                } catch {
                    # capture failure leaves persistentRows false
                }
            }
            if (-not $bestMetrics) {
                Copy-Item $attemptCapture $bestTempCapture -Force
                $bestMetrics = $metrics
            }
            break
        }
        if (-not $bestMetrics) {
            Copy-Item $attemptCapture $bestTempCapture -Force
            $bestMetrics = $metrics
        }
    }

    if (-not $bestMetrics) {
        Write-Output 'FAIL: no usable window capture was produced before the smoke test exited'
        exit 1
    }
    Copy-Item $bestTempCapture $CapturePath -Force

    Wait-Process -Id $proc.Id -Timeout 10 -ErrorAction SilentlyContinue
    if (-not $proc.HasExited) {
        Stop-Process -Id $proc.Id -Force -ErrorAction SilentlyContinue
        Write-Output 'FAIL: smoke test did not finish its frame measurement'
        exit 1
    }

    $stdout = Get-Content $stdoutPath -Raw -ErrorAction SilentlyContinue
    if (-not $stdout) { $stdout = '' }
    $stderr = Get-Content $stderrPath -Raw -ErrorAction SilentlyContinue

    $frameMatch = [regex]::Match($stdout, 'SMOKE frames=(\d+) fps=([0-9.]+) max_frame_gap_ms=([0-9.]+)')
    $memoryMatch = [regex]::Match($stdout, 'SMOKE memory_before_bytes=(\d+) memory_after_bytes=(\d+) peak_bytes=(\d+)')
    $sizeMatch = [regex]::Match($stdout, 'size_of_set: Some\((\d+)\)')
    $boundsMatch = [regex]::Match($stdout, 'SMOKE inventory_bounds Rect \{ x: [^,]+, y: [^,]+, width: ([0-9.]+), height: ([0-9.]+)')

    $proc.Refresh()
    $exitCode = $null
    if ($proc.HasExited) {
        try { $exitCode = $proc.ExitCode } catch { $exitCode = $null }
    }

    $failures = @()
    if ($null -ne $exitCode -and $exitCode -ne 0) { $failures += "smoke-test exit code was $exitCode" }
    if (-not $frameMatch.Success) { $failures += 'frame measurement missing from smoke output' }
    if (-not $memoryMatch.Success) { $failures += 'memory measurement missing from smoke output' }
    if (-not $sizeMatch.Success) { $failures += 'virtual accessibility set size missing from smoke output' }
    if (-not $boundsMatch.Success) { $failures += 'inventory bounds missing from smoke output' }
    if (-not $visibleRows) {
        $failures += "painted central-table row ink was absent or too weak (best $($bestMetrics.InkPct.ToString('0.000'))%)"
    }
    if ($visibleRows -and -not $persistentRows) {
        $failures += 'rows were visible in a transient frame but not in the settle-delay capture: rendering does not persist'
    }

    $frames = 0
    $fps = 0.0
    $maxGap = 0.0
    if ($frameMatch.Success) {
        $frames = [int]$frameMatch.Groups[1].Value
        $fps = [double]$frameMatch.Groups[2].Value
        $maxGap = [double]$frameMatch.Groups[3].Value
        if ($frames -lt 100) { $failures += "only $frames paced frames measured" }
        if ($fps -lt 30.0) { $failures += "frame rate below 30 fps: $fps" }
    }
    if ($sizeMatch.Success -and [int]$sizeMatch.Groups[1].Value -lt $Rows) {
        $failures += "virtual accessibility size $($sizeMatch.Groups[1].Value) is below requested rows $Rows"
    }
    if ($boundsMatch.Success) {
        if ([double]$boundsMatch.Groups[1].Value -le 0 -or [double]$boundsMatch.Groups[2].Value -le 0) {
            $failures += 'inventory bounds are empty'
        }
    }

    Write-Output "capture: $CapturePath"
    $dpiLabel = Confirm-Wc02WindowDpi $bestMetrics.DpiSample $ExpectedDpi
    Write-Output ("window: {0}x{1}; {2}; palette content-bg {3}% nav-bg {4}%; central-table light ink {5}%" -f
        $bestMetrics.Width, $bestMetrics.Height, $dpiLabel,
        $bestMetrics.ContentPct.ToString('0.00'), $bestMetrics.NavPct.ToString('0.00'),
        $bestMetrics.InkPct.ToString('0.000'))
    if ($frameMatch.Success) {
        Write-Output "frames: $frames; fps: $fps; max_frame_gap_ms: $maxGap"
    }
    if ($memoryMatch.Success) {
        Write-Output "memory_before_bytes: $($memoryMatch.Groups[1].Value); memory_after_bytes: $($memoryMatch.Groups[2].Value); peak_bytes: $($memoryMatch.Groups[3].Value)"
    }
    if ($sizeMatch.Success) {
        Write-Output "virtual accessibility size_of_set: $($sizeMatch.Groups[1].Value)"
    }

    if ($failures.Count -eq 0) {
        Write-Output 'RESULT WC-02 10k visible-rendering validation passed'
        exit 0
    }
    foreach ($failure in $failures) { Write-Output "FAIL: $failure" }
    if ($stderr) { Write-Output "stderr tail: $($stderr.Substring([Math]::Max(0, $stderr.Length - 500)))" }
    exit 1
} finally {
    $env:LOCALAPPDATA = $oldLocalAppData
    if ($null -ne $oldRenderer) { $env:ZGX_RENDERER = $oldRenderer }
    if ($proc -and -not $proc.HasExited) {
        Stop-Process -Id $proc.Id -Force -ErrorAction SilentlyContinue
    }
    Remove-Item $isolatedLocalAppData -Recurse -Force -ErrorAction SilentlyContinue
}
