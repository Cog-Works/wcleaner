# Painted-pixel evidence: capture the SCREEN at the window rectangle (what a
# user would actually see) and assert the shell palette covers it.
# Renderer selection: ZGX_RENDERER=gpu presents correctly on this VM even
# though the only adapter is the Microsoft Basic Render Driver (CPU, Dx12) —
# independent validation confirmed the first frame is drawn by the GPU path
# on that adapter. The software raster path does NOT present on this VM's
# display stack (the window is transparent to what is behind it), which is a
# raster-path presentation boundary documented in docs/m0-feasibility.md.
# The default here is therefore gpu, the path real hardware takes; pass
# PIXEL_TEST_RENDERER=raster to reproduce the raster negative boundary.
Add-Type -AssemblyName System.Drawing
if (-not $env:PIXEL_TEST_RENDERER) {
    $env:ZGX_RENDERER = 'gpu'
} else {
    $env:ZGX_RENDERER = $env:PIXEL_TEST_RENDERER
}
# The fixture ignores persisted appearance, never discovers live apps, and
# gives this check the default Precision paint without closing a user's app.
$proc = Start-Process 'C:\Users\Administrator\repos\wcleaner\target\debug\wcleaner-desktop.exe' -ArgumentList '--fixture-rows=10000' -PassThru
Start-Sleep 8
Add-Type -AssemblyName UIAutomationClient
$root = [System.Windows.Automation.AutomationElement]::RootElement
$cond = New-Object System.Windows.Automation.PropertyCondition([System.Windows.Automation.AutomationElement]::ProcessIdProperty, $proc.Id)
$win = $root.FindFirst([System.Windows.Automation.TreeScope]::Children, $cond)
if (-not $win) { Write-Host 'no window'; Stop-Process -Id $proc.Id -Force -ErrorAction SilentlyContinue; exit 1 }
$wr = $win.Current.BoundingRectangle
$w = [int]$wr.Width; $h = [int]$wr.Height
Write-Host "window at $([int]$wr.Left),$([int]$wr.Top) size ${w}x${h}"
$bmp = New-Object System.Drawing.Bitmap($w, $h)
$g = [System.Drawing.Graphics]::FromImage($bmp)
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
Write-Host "screen-capture top colors at window rect:"
$hist.GetEnumerator() | Sort-Object Value -Descending | Select-Object -First 6 | ForEach-Object {
    Write-Host ("  " + $_.Key + " " + [math]::Round(100.0*$_.Value/$total,1) + "%")
}
$contentPct = 0; $navPct = 0
foreach ($color in @('0B0E14', '141923')) {
    if ($hist.ContainsKey($color)) { $contentPct += 100.0 * $hist[$color] / $total }
}
$contentPct = [math]::Round($contentPct, 1)
if ($hist.ContainsKey('0F131B')) { $navPct = [math]::Round(100.0*$hist['0F131B']/$total,1) }
Write-Host ("palette coverage: content-bg " + $contentPct + "% nav-bg " + $navPct + "%")
$bmp.Save('C:\Users\Administrator\wcleaner-screen-capture.png', [System.Drawing.Imaging.ImageFormat]::Png)
Write-Host 'capture saved'
$g.Dispose(); $bmp.Dispose()
Stop-Process -Id $proc.Id -Force -ErrorAction SilentlyContinue
# verdict: the shell palette must cover the content area. On the default gpu
# path absence is a genuine failure; on the raster path absence reproduces the
# documented raster presentation boundary of this VM instead.
if ($contentPct -gt 20 -and $navPct -gt 2) {
    Write-Host 'RESULT painted-pixel validation passed'
    exit 0
}
if ($env:ZGX_RENDERER -eq 'raster') {
    Write-Host 'RESULT painted pixels absent on the raster path (documented raster presentation boundary on this VM)'
    exit 2
}
Write-Host 'RESULT FAIL painted pixels absent on the gpu path, which presents on this VM'
exit 1
