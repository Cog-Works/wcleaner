# WC-72 validation: long-translation layout in dense modules, English baseline
# vs German. Scrollable rows below the viewport legitimately report layout
# coordinates outside the window, so vertical position is never a clipping
# signal. The meaningful geometric defect signature is HORIZONTAL overflow of
# an in-viewport control: a button whose rectangle intersects the window
# vertically but extends past the window's right edge is genuinely clipped —
# horizontal scrolling never exists in this shell. German is evidence only
# against the English baseline: the check fails when German produces MORE
# in-viewport horizontal overflow than English in the same module.
# Exit 0 = pass.

param(
    [string]$Exe = 'C:\Users\Administrator\repos\wcleaner\target\debug\wcleaner-desktop.exe'
)

Add-Type -AssemblyName UIAutomationClient
Add-Type -AssemblyName UIAutomationTypes

$settingsPath = Join-Path $env:LOCALAPPDATA 'WCleaner\settings.json'
$original = Get-Content $settingsPath -Raw -ErrorAction SilentlyContinue

function Write-Settings([string]$lang) {
    $json = [ordered]@{
        schema_version = 1; theme = 'light'; font_scale = 1.0; language = $lang
        start_module = 'programs'; picker_compact = $false; minimize_to_tray = $false
        update_checks_enabled = $false; update_manifest_url = ''; update_signer_thumbprint = ''
        update_verifying_key = ''; update_key_id = ''; hidden_modules = @()
    }
    [System.IO.File]::WriteAllText($settingsPath, ($json | ConvertTo-Json -Compress), (New-Object System.Text.UTF8Encoding($false)))
}

function Get-Root($procId) {
    $p = Get-Process -Id $procId -ErrorAction SilentlyContinue
    if (-not $p -or $p.MainWindowHandle -eq 0) { return $null }
    return [System.Windows.Automation.AutomationElement]::FromHandle($p.MainWindowHandle)
}

function Invoke-Named($rootEl, [string]$name) {
    $cond = New-Object System.Windows.Automation.AndCondition(
        (New-Object System.Windows.Automation.PropertyCondition([System.Windows.Automation.AutomationElement]::ControlTypeProperty, [System.Windows.Automation.ControlType]::Button)),
        (New-Object System.Windows.Automation.PropertyCondition([System.Windows.Automation.AutomationElement]::NameProperty, $name))
    )
    $el = $rootEl.FindFirst([System.Windows.Automation.TreeScope]::Subtree, $cond)
    if (-not $el) { return $false }
    try {
        $el.GetCurrentPattern([System.Windows.Automation.InvokePattern]::Pattern).Invoke()
        return $true
    } catch { return $false }
}

function Measure-ModuleOverflow([string]$lang, [string[]]$modules) {
    # returns a hashtable module -> in-viewport horizontal-overflow count
    Write-Settings $lang
    Get-Process wcleaner-desktop -ErrorAction SilentlyContinue | Stop-Process -Force
    Start-Sleep 1
    $proc = Start-Process $Exe -PassThru
    Start-Sleep 10
    $result = @{}
    $root = Get-Root $proc.Id
    if (-not $root) {
        foreach ($m in $modules) { $result[$m] = -1 }
        Get-Process wcleaner-desktop -ErrorAction SilentlyContinue | Stop-Process -Force
        return $result
    }
    $winRect = $root.Current.BoundingRectangle
    $buttonCond = New-Object System.Windows.Automation.PropertyCondition([System.Windows.Automation.AutomationElement]::ControlTypeProperty, [System.Windows.Automation.ControlType]::Button)
    foreach ($mod in $modules) {
        if (-not (Invoke-Named (Get-Root $proc.Id) $mod)) {
            $result[$mod] = -1
            continue
        }
        Start-Sleep -Milliseconds 1500
        # wait for real content: inventory-driven rows only exist (and only
        # overflow) once data loads; an empty module cannot exhibit the defect
        $r2 = Get-Root $proc.Id
        $waited = 0
        while ($waited -lt 20000) {
            $probe = $r2.FindAll([System.Windows.Automation.TreeScope]::Subtree, $buttonCond)
            if ($probe.Count -gt 20) { break }
            Start-Sleep -Milliseconds 1500
            $waited += 1500
            $r2 = Get-Root $proc.Id
        }
        $buttons = $r2.FindAll([System.Windows.Automation.TreeScope]::Subtree, $buttonCond)
        $overflow = 0
        foreach ($b in $buttons) {
            $br = $b.Current.BoundingRectangle
            if ($br.Width -le 0 -or $br.Height -le 0) { continue }
            # in-viewport only: the rectangle must intersect the window
            # vertically; rows below the scroll viewport report layout-space
            # coordinates and are not evidence of anything
            $verticallyVisible = ($br.Top -lt $winRect.Bottom) -and ($br.Bottom -gt $winRect.Top)
            if (-not $verticallyVisible) { continue }
            if ($br.Right -gt ($winRect.Right + 4)) {
                $overflow++
                Write-Host ('    overflow-right [' + $lang + '/' + $mod + ']: "' + $b.Current.Name + '" right=' + [int]$br.Right + ' winright=' + [int]$winRect.Right + ' size=' + [int]$br.Width + 'x' + [int]$br.Height + ' top=' + [int]$br.Top)
            }
            # left-edge clipping is the same defect mirrored: a control that
            # starts left of the content area is partially inaccessible
            if ($br.Left -lt ($winRect.Left - 4)) {
                $overflow++
                Write-Host ('    overflow-left [' + $lang + '/' + $mod + ']: "' + $b.Current.Name + '" left=' + [int]$br.Left + ' winleft=' + [int]$winRect.Left + ' size=' + [int]$br.Width + 'x' + [int]$br.Height + ' top=' + [int]$br.Top)
            }
            # collapsed in-viewport controls (near-zero width or height)
            # indicate text/layout being squeezed away rather than clipped
            if ($br.Width -lt 12 -or $br.Height -lt 10) {
                $overflow++
                Write-Host ('    collapsed [' + $lang + '/' + $mod + ']: "' + $b.Current.Name + '" size=' + [int]$br.Width + 'x' + [int]$br.Height + ' top=' + [int]$br.Top)
            }
        }
        $result[$mod] = $overflow
    }
    Get-Process wcleaner-desktop -ErrorAction SilentlyContinue | Stop-Process -Force
    return $result
}

try {
    $enModules = @('Programs', 'Hunter', 'Windows apps', 'Operation history', 'Browser extensions', 'Browser cleaner', 'Backup Manager', 'Junk files', 'Windows tools', 'Startup programs', 'Settings')
    $deModules = @('Programme', 'Jäger', 'Windows-Apps', 'Operationsverlauf', 'Browser-Erweiterungen', 'Browser-Bereinigung', 'Sicherungs-Manager', 'Junk-Dateien', 'Windows-Tools', 'Autostart-Programme', 'Einstellungen')

    $en = Measure-ModuleOverflow 'en' $enModules
    $de = Measure-ModuleOverflow 'de' $deModules

    $failures = @()
    for ($i = 0; $i -lt $enModules.Count; $i++) {
        $enCount = $en[$enModules[$i]]
        $deCount = $de[$deModules[$i]]
        Write-Output ('  ' + $enModules[$i] + ': in-viewport horizontal overflow en=' + $enCount + ' de=' + $deCount)
        if ($enCount -lt 0 -or $deCount -lt 0) {
            $failures += "module not measurable in one language: $($enModules[$i])"
            continue
        }
        if ($deCount -gt $enCount) {
            $failures += "$($enModules[$i]): German increases in-viewport horizontal overflow $enCount -> $deCount"
        }
        if ($enCount -gt 0) {
            $failures += "$($enModules[$i]): $enCount in-viewport controls horizontally clipped in English (language-independent layout defect)"
        }
    }

    if ($failures.Count -eq 0) {
        Write-Output 'RESULT dense-layout validation passed (zero in-viewport horizontal overflow in both languages)'
        exit 0
    }
    foreach ($f in $failures) { Write-Output "FAIL: $f" }
    exit 1
} finally {
    if ($original) { [System.IO.File]::WriteAllText($settingsPath, $original, (New-Object System.Text.UTF8Encoding($false))) }
    Get-Process wcleaner-desktop -ErrorAction SilentlyContinue | Stop-Process -Force -ErrorAction SilentlyContinue
}
