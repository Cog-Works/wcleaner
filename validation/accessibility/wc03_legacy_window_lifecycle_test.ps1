param(
    [string]$Exe = "$PSScriptRoot\..\..\target\debug\wcleaner-desktop.exe",
    [ValidateSet('raster','auto-raster','direct-bitblt')]
    [string]$Mode = 'raster',
    [string]$CapturePrefix = "$env:TEMP\wcleaner-wc03-$Mode"
)

$ErrorActionPreference = 'Stop'

Add-Type -AssemblyName UIAutomationClient
Add-Type -AssemblyName System.Drawing
Add-Type -AssemblyName System.Windows.Forms
Add-Type -TypeDefinition @"
using System;
using System.Runtime.InteropServices;
public static class Wc03LegacyWindowProbe {
    [DllImport("user32.dll")] public static extern bool SetForegroundWindow(System.IntPtr h);
    [DllImport("user32.dll")] public static extern bool ShowWindow(System.IntPtr h, int cmd);
}
"@

function Measure-WindowCapture {
    param(
        [System.IntPtr]$Handle,
        [string]$Path
    )
    $element = [System.Windows.Automation.AutomationElement]::FromHandle($Handle)
    if ($null -eq $element) { throw 'UIA window element is unavailable' }
    $rect = $element.Current.BoundingRectangle
    $width = [int]$rect.Width
    $height = [int]$rect.Height
    if ($width -le 0 -or $height -le 0) { throw "invalid window rectangle $rect" }
    $bitmap = New-Object System.Drawing.Bitmap($width, $height)
    $graphics = [System.Drawing.Graphics]::FromImage($bitmap)
    $graphics.CopyFromScreen([int]$rect.Left, [int]$rect.Top, 0, 0, $bitmap.Size)
    $bitmap.Save($Path, [System.Drawing.Imaging.ImageFormat]::Png)

    $total = 0
    $background = 0
    $dark = 0
    for ($x = 0; $x -lt $width; $x += 4) {
        for ($y = 0; $y -lt $height; $y += 4) {
            $color = $bitmap.GetPixel($x, $y)
            $total += 1
            if ($color.R -eq 0xF5 -and $color.G -eq 0xF6 -and $color.B -eq 0xF8) {
                $background += 1
            }
            if ($color.R -lt 100 -and $color.G -lt 110 -and $color.B -lt 120) {
                $dark += 1
            }
        }
    }
    $graphics.Dispose()
    $bitmap.Dispose()
    [pscustomobject]@{
        Width = $width
        Height = $height
        BackgroundPercent = 100.0 * $background / $total
        DarkPercent = 100.0 * $dark / $total
        Path = $Path
    }
}

function Assert-PaintedFixture {
    param(
        [pscustomobject]$Metrics,
        [string]$Phase
    )
    if ($Metrics.BackgroundPercent -lt 90.0) {
        throw "$Phase painted fixture background coverage too low: $($Metrics.BackgroundPercent)%"
    }
    if ($Metrics.DarkPercent -lt 0.1) {
        throw "$Phase dark text/control ink coverage too low: $($Metrics.DarkPercent)%"
    }
}

$previousRenderer = $env:ZGX_RENDERER
$previousD3d11 = $env:ZGX_D3D11
$previousDcompMissing = $env:ZGX_DCOMP_MISSING
$previousGpuUnavailable = $env:ZGX_GPU_UNAVAILABLE
$previousLocalAppData = $env:LOCALAPPDATA
$process = $null
$form = $null

try {
    Remove-Item Env:ZGX_RENDERER, Env:ZGX_D3D11, Env:ZGX_DCOMP_MISSING, Env:ZGX_GPU_UNAVAILABLE -ErrorAction SilentlyContinue
    switch ($Mode) {
        'raster' { $env:ZGX_RENDERER = 'raster' }
        'auto-raster' {
            $env:ZGX_RENDERER = 'auto'
            $env:ZGX_GPU_UNAVAILABLE = '1'
        }
        'direct-bitblt' {
            $env:ZGX_D3D11 = '1'
            $env:ZGX_DCOMP_MISSING = '1'
        }
    }
    $env:LOCALAPPDATA = Join-Path $env:TEMP "wcleaner-wc03-lifecycle-$Mode-localappdata"
    $process = Start-Process $Exe -ArgumentList '--fixture-tree' -PassThru
    Start-Sleep -Seconds 3
    $live = Get-Process -Id $process.Id -ErrorAction SilentlyContinue
    if ($null -eq $live) { throw 'desktop process exited before lifecycle validation' }
    $handle = [System.IntPtr]$live.MainWindowHandle
    if ($handle -eq [System.IntPtr]::Zero) { throw 'desktop main window handle is zero' }

    [void][Wc03LegacyWindowProbe]::SetForegroundWindow($handle)
    $initial = Measure-WindowCapture -Handle $handle -Path "$CapturePrefix-initial.png"
    Assert-PaintedFixture -Metrics $initial -Phase 'initial'

    $element = [System.Windows.Automation.AutomationElement]::FromHandle($handle)
    $rect = $element.Current.BoundingRectangle
    $form = New-Object System.Windows.Forms.Form
    $form.StartPosition = 'Manual'
    $form.Location = New-Object System.Drawing.Point([int]$rect.Left, [int]$rect.Top)
    $form.Size = New-Object System.Drawing.Size([int]$rect.Width, [int]$rect.Height)
    $form.FormBorderStyle = 'None'
    $form.BackColor = [System.Drawing.Color]::Black
    $form.TopMost = $true
    $form.ShowInTaskbar = $false
    $form.Show()
    Start-Sleep -Seconds 3
    $live.Refresh()
    if ($live.HasExited) { throw 'desktop exited while fully occluded' }
    $form.Close()
    $form.Dispose()
    $form = $null
    Start-Sleep -Seconds 3
    $afterOcclusion = Measure-WindowCapture -Handle $handle -Path "$CapturePrefix-after-occlusion.png"
    Assert-PaintedFixture -Metrics $afterOcclusion -Phase 'after-occlusion'

    [void][Wc03LegacyWindowProbe]::ShowWindow($handle, 6)
    Start-Sleep -Seconds 2
    [void][Wc03LegacyWindowProbe]::ShowWindow($handle, 9)
    Start-Sleep -Seconds 4
    $live.Refresh()
    if ($live.HasExited) { throw 'desktop exited across minimize/restore' }
    $afterMinimize = Measure-WindowCapture -Handle $handle -Path "$CapturePrefix-after-minimize.png"
    Assert-PaintedFixture -Metrics $afterMinimize -Phase 'after-minimize'

    "mode: $Mode"
    "initial: $($initial.Width)x$($initial.Height); fixture background $($initial.BackgroundPercent)%; dark ink $($initial.DarkPercent)%"
    "after occlusion: fixture background $($afterOcclusion.BackgroundPercent)%; dark ink $($afterOcclusion.DarkPercent)%"
    "after minimize/restore: fixture background $($afterMinimize.BackgroundPercent)%; dark ink $($afterMinimize.DarkPercent)%"
    "RESULT WC-03 legacy window lifecycle validation passed"
}
finally {
    if ($null -ne $form) { $form.Dispose() }
    if ($null -ne $process) {
        $live = Get-Process -Id $process.Id -ErrorAction SilentlyContinue
        if ($null -ne $live) { Stop-Process -Id $process.Id -Force -ErrorAction SilentlyContinue }
    }
    if ($null -eq $previousRenderer) { Remove-Item Env:ZGX_RENDERER -ErrorAction SilentlyContinue } else { $env:ZGX_RENDERER = $previousRenderer }
    if ($null -eq $previousD3d11) { Remove-Item Env:ZGX_D3D11 -ErrorAction SilentlyContinue } else { $env:ZGX_D3D11 = $previousD3d11 }
    if ($null -eq $previousDcompMissing) { Remove-Item Env:ZGX_DCOMP_MISSING -ErrorAction SilentlyContinue } else { $env:ZGX_DCOMP_MISSING = $previousDcompMissing }
    if ($null -eq $previousGpuUnavailable) { Remove-Item Env:ZGX_GPU_UNAVAILABLE -ErrorAction SilentlyContinue } else { $env:ZGX_GPU_UNAVAILABLE = $previousGpuUnavailable }
    if ($null -eq $previousLocalAppData) { Remove-Item Env:LOCALAPPDATA -ErrorAction SilentlyContinue } else { $env:LOCALAPPDATA = $previousLocalAppData }
}
