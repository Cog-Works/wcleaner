# Visual sweep: capture several modules through the gpu path for legibility review.
Add-Type -AssemblyName System.Drawing
Add-Type -AssemblyName UIAutomationClient
Get-Process wcleaner-desktop -ErrorAction SilentlyContinue | Stop-Process -Force
Start-Sleep 1
$env:ZGX_RENDERER = 'gpu'
$modules = @('settings', 'hunter', 'autoruns')
foreach ($m in $modules) {
    Get-Process wcleaner-desktop -ErrorAction SilentlyContinue | Stop-Process -Force
    Start-Sleep 1
    $env:WCDESKTOP_START_MODULE = $m
    $proc = Start-Process 'C:\Users\Administrator\repos\wcleaner\target\debug\wcleaner-desktop.exe' -PassThru
    Start-Sleep 8
    $root = [System.Windows.Automation.AutomationElement]::RootElement
    $cond = New-Object System.Windows.Automation.PropertyCondition([System.Windows.Automation.AutomationElement]::NameProperty, 'WCleaner')
    $win = $root.FindFirst([System.Windows.Automation.TreeScope]::Children, $cond)
    if (-not $win) { Write-Host "$m no window"; continue }
    $wr = $win.Current.BoundingRectangle
    $bmp = New-Object System.Drawing.Bitmap([int]$wr.Width, [int]$wr.Height)
    $g = [System.Drawing.Graphics]::FromImage($bmp)
    $g.CopyFromScreen([int]$wr.Left, [int]$wr.Top, 0, 0, $bmp.Size)
    $bmp.Save("C:\Users\Administrator\visual-$m.png", [System.Drawing.Imaging.ImageFormat]::Png)
    $g.Dispose(); $bmp.Dispose()
    Write-Host "$m captured"
    Stop-Process -Id $proc.Id -Force -ErrorAction SilentlyContinue
}
