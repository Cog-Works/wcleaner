param(
    [string]$TargetDir = (Join-Path (Split-Path -Parent $PSScriptRoot) 'target\i686-pc-windows-msvc\debug')
)

$ErrorActionPreference = 'Stop'

function Fail([string]$Message) {
    Write-Host "FAIL: $Message"
    exit 1
}

function Get-PeMachine([string]$Path) {
    $bytes = [System.IO.File]::ReadAllBytes($Path)
    if ($bytes.Length -lt 0x40) {
        Fail "$Path is too small to be a PE binary"
    }
    $peOffset = [System.BitConverter]::ToUInt32($bytes, 0x3c)
    if ($peOffset -gt ($bytes.Length - 6)) {
        Fail "$Path has an out-of-range PE header offset"
    }
    if ($bytes[$peOffset] -ne 0x50 -or $bytes[$peOffset + 1] -ne 0x45) {
        Fail "$Path is missing the PE signature"
    }
    return [System.BitConverter]::ToUInt16($bytes, $peOffset + 4)
}

function Invoke-Probe([string]$Exe, [string]$Arguments) {
    $stdoutPath = Join-Path $env:TEMP ("wcleaner-x86-smoke-" + [guid]::NewGuid().ToString('N') + '.out')
    $stderrPath = Join-Path $env:TEMP ("wcleaner-x86-smoke-" + [guid]::NewGuid().ToString('N') + '.err')
    try {
        $process = Start-Process `
            -FilePath $Exe `
            -ArgumentList $Arguments `
            -NoNewWindow `
            -Wait `
            -PassThru `
            -RedirectStandardOutput $stdoutPath `
            -RedirectStandardError $stderrPath
        $stdout = if (Test-Path $stdoutPath) { [System.IO.File]::ReadAllText($stdoutPath) } else { '' }
        $stderr = if (Test-Path $stderrPath) { [System.IO.File]::ReadAllText($stderrPath) } else { '' }
        return [pscustomobject]@{
            ExitCode = $process.ExitCode
            Stdout = $stdout
            Stderr = $stderr
        }
    } finally {
        Remove-Item $stdoutPath,$stderrPath -Force -ErrorAction SilentlyContinue
    }
}

$cli = Join-Path $TargetDir 'wcleaner-cli.exe'
$worker = Join-Path $TargetDir 'wcleaner-elevated-worker.exe'

foreach ($exe in @($cli, $worker)) {
    if (-not (Test-Path $exe)) {
        Fail "missing x86 binary: $exe"
    }
    $machine = Get-PeMachine $exe
    if ($machine -ne 0x014c) {
        Fail "$exe is not an I386 PE binary (machine type 0x{0:x4})" -f $machine
    }
}

$cliProbe = Invoke-Probe $cli '--help'
if ($cliProbe.ExitCode -ne 0) {
    Fail "x86 CLI --help exited $($cliProbe.ExitCode): $($cliProbe.Stderr.Trim())"
}
if ($cliProbe.Stdout -notmatch 'WCleaner command line interface' -or $cliProbe.Stdout -notmatch 'Usage:') {
    Fail 'x86 CLI launched but did not print the expected help surface'
}

# The elevated worker is an internal typed-operation helper rather than a user
# CLI. Its argument validator currently exits 1 with this exact usage error.
# Reaching that validator still proves that the 32-bit binary loaded, located
# its runtime dependencies, initialized, and executed entrypoint code.
$workerProbe = Invoke-Probe $worker '--help'
$workerText = $workerProbe.Stdout + $workerProbe.Stderr
if ($workerProbe.ExitCode -ne 1) {
    Fail "x86 elevated-worker --help exited $($workerProbe.ExitCode), expected usage-error exit 1"
}
if ($workerText -notmatch 'usage: wcleaner-elevated-worker --ipc SECRET_FILE') {
    Fail 'x86 elevated-worker launched but did not reach the expected argument validator'
}

Write-Host 'x86 CLI: I386 PE loaded and --help exited 0 under the x64 Windows host'
Write-Host 'x86 elevated worker: I386 PE loaded and reached argument validation under the x64 Windows host'
Write-Host 'RESULT x86 WOW64 smoke validation passed'
