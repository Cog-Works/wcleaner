# WC-72 validation: broad settings round-trip driven through the desktop UI.
# The application runs with an isolated LOCALAPPDATA directory and starts with
# no settings file. Every write is produced by invoking real accessible
# controls; the harness never seeds or edits the operator's settings. Exit 0 =
# pass.

param(
    [string]$Exe = 'C:\Users\Administrator\repos\wcleaner\target\debug\wcleaner-desktop.exe'
)

Add-Type -AssemblyName UIAutomationClient
Add-Type -AssemblyName UIAutomationTypes

$isolated = Join-Path $env:TEMP ('wcleaner-settings-uia-' + [guid]::NewGuid().ToString('N'))
$settingsDir = Join-Path $isolated 'WCleaner'
New-Item -ItemType Directory -Force -Path $settingsDir | Out-Null
$settingsPath = Join-Path $settingsDir 'settings.json'
$script:failures = @()
$proc = $null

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

function Wait-NamedButton($rootEl, [string]$name, [int]$timeoutMs = 5000) {
    $deadline = [Diagnostics.Stopwatch]::StartNew()
    while ($deadline.ElapsedMilliseconds -lt $timeoutMs) {
        $el = Find-NamedButton $rootEl $name
        if ($el) { return $el }
        Start-Sleep -Milliseconds 200
    }
    return $null
}

function Invoke-Named($rootEl, [string]$name) {
    $el = Wait-NamedButton $rootEl $name
    if (-not $el) { return $false }
    try {
        $el.GetCurrentPattern([System.Windows.Automation.InvokePattern]::Pattern).Invoke()
        return $true
    } catch {
        return $false
    }
}

function Read-Settings {
    if (-not (Test-Path $settingsPath)) { return $null }
    try {
        return Get-Content $settingsPath -Raw -ErrorAction Stop | ConvertFrom-Json -ErrorAction Stop
    } catch {
        return $null
    }
}

function Wait-SettingPredicate([scriptblock]$predicate, [int]$timeoutMs = 5000) {
    $deadline = [Diagnostics.Stopwatch]::StartNew()
    while ($deadline.ElapsedMilliseconds -lt $timeoutMs) {
        $settings = Read-Settings
        if ($settings -and (& $predicate $settings)) { return $true }
        Start-Sleep -Milliseconds 200
    }
    return $false
}

function Add-Failure([string]$message) {
    $script:failures += $message
}

function Invoke-And-Require($rootEl, [string]$buttonName, [scriptblock]$predicate, [string]$evidence) {
    if (-not (Invoke-Named $rootEl $buttonName)) {
        Add-Failure "$buttonName button not present/invokable"
        return
    }
    if (Wait-SettingPredicate $predicate) {
        Write-Output "${evidence}: yes"
    } else {
        Add-Failure "$evidence did not persist in the isolated settings.json"
    }
}

try {
    $psi = New-Object System.Diagnostics.ProcessStartInfo
    $psi.FileName = $Exe
    $psi.UseShellExecute = $false
    $psi.EnvironmentVariables['LOCALAPPDATA'] = $isolated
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

    if (-not (Invoke-Named $root 'Settings')) {
        Add-Failure 'Settings nav button not invokable'
    } elseif (-not (Wait-NamedButton $root 'Theme: Dark')) {
        Add-Failure 'settings module did not expose contextual theme controls'
    }

    Invoke-And-Require $root 'Theme: Light' { param($s) $s.theme -eq 'light' } 'theme persisted as light through UI invoke'
    Invoke-And-Require $root 'Theme: Dark' { param($s) $s.theme -eq 'dark' } 'theme round-tripped to dark through UI invoke'

    Invoke-And-Require $root 'Font scale: 125%' { param($s) [double]$s.font_scale -eq 1.25 } 'font scale persisted as 1.25 through UI invoke'
    Invoke-And-Require $root 'Font scale: 100%' { param($s) [double]$s.font_scale -eq 1.0 } 'font scale round-tripped to 1.0 through UI invoke'

    Invoke-And-Require $root 'Font family: Consolas' { param($s) $s.font_family -eq 'consolas' } 'font family persisted as consolas through UI invoke'
    Invoke-And-Require $root 'Font family: System default' { param($s) $s.font_family -eq 'system' } 'font family round-tripped to system through UI invoke'

    Invoke-And-Require $root 'Language: Deutsch' { param($s) $s.language -eq 'de' } 'language persisted as de through UI invoke'
    Invoke-And-Require $root 'Language: English' { param($s) $s.language -eq 'en' } 'language round-tripped to en through UI invoke'

    Invoke-And-Require $root 'Start module: Windows tools' { param($s) $s.start_module -eq 'windows-tools' } 'start module persisted as windows-tools through UI invoke'
    Invoke-And-Require $root 'Start module: Programs' { param($s) $s.start_module -eq 'programs' } 'start module round-tripped to programs through UI invoke'

    Invoke-And-Require $root 'Picker density: Picker: normal' { param($s) $s.picker_compact -eq $true } 'picker density persisted as compact through UI invoke'
    Invoke-And-Require $root 'Picker density: Picker: compact' { param($s) $s.picker_compact -eq $false } 'picker density round-tripped to normal through UI invoke'

    Invoke-And-Require $root 'Picker tray icon preference: Picker tray icon: disabled' { param($s) $s.minimize_to_tray -eq $true } 'picker tray preference persisted as enabled through UI invoke'
    Invoke-And-Require $root 'Picker tray icon preference: Picker tray icon: enabled' { param($s) $s.minimize_to_tray -eq $false } 'picker tray preference round-tripped to disabled through UI invoke'

    if (Invoke-Named $root 'Hide module: Programs') {
        Start-Sleep -Milliseconds 700
        $settings = Read-Settings
        if ($settings -and -not ($settings.hidden_modules -contains 'programs')) {
            Write-Output 'hiding the configured start module refused without mutation: yes'
        } else {
            Add-Failure 'hiding the configured start module mutated hidden_modules'
        }
    } else {
        Add-Failure 'Hide module: Programs control not present/invokable for validation probe'
    }

    Invoke-And-Require $root 'Hide module: Junk files' { param($s) $s.hidden_modules -contains 'junk-files' } 'module visibility persisted junk-files as hidden through UI invoke'
    if (-not (Wait-NamedButton $root 'Show module: Junk files')) {
        Add-Failure 'visibility control did not rebuild to Show module after hiding junk-files'
    }
    Invoke-And-Require $root 'Show module: Junk files' { param($s) -not ($s.hidden_modules -contains 'junk-files') } 'module visibility round-tripped junk-files to visible through UI invoke'
    if (-not (Wait-NamedButton $root 'Hide module: Junk files')) {
        Add-Failure 'visibility control did not rebuild to Hide module after the round-trip'
    }

    if ($script:failures.Count -eq 0) {
        Write-Output 'RESULT broad settings round-trip validation passed'
        exit 0
    }
    foreach ($failure in $script:failures) { Write-Output "FAIL: $failure" }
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
