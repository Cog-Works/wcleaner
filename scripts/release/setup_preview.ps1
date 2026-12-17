#requires -Version 7.2
$ErrorActionPreference = 'Stop'
Set-StrictMode -Version Latest
function Check([string]$step) {
    if ($LASTEXITCODE -ne 0) { throw "$step failed ($LASTEXITCODE)" }
}

$env:PATH = "$env:USERPROFILE\.dotnet\tools;$env:PATH"
$env:CARGO_TARGET_X86_64_PC_WINDOWS_MSVC_RUSTFLAGS = '-Ctarget-feature=+crt-static'
$drop = Join-Path $PWD 'target/setup-preview'
$work = Join-Path $PWD 'target/setup-check'
New-Item -ItemType Directory -Path $drop, $work | Out-Null
& dotnet tool install --global wix --version 6.0.2
Check 'Install WiX'
& wix extension add -g WixToolset.BootstrapperApplications.wixext/6.0.2
Check 'Install WiX Burn extension'
& ./installer/build.ps1 -AllowUnsigned

$version = & python -B -c "import tomllib; print(tomllib.load(open('Cargo.toml','rb'))['workspace']['package']['version'])"
Check 'Read Cargo version'
if ($version -notmatch '^\d{1,3}\.\d{1,3}\.\d{1,5}$') { throw 'Unsupported package version' }
$msi = (Get-Item -LiteralPath './installer/wcleaner.msi').FullName
$output = Join-Path $drop "WCleaner-$version-Setup-x64-UNSIGNED.exe"
& wix build -arch x64 -pdbtype none -ext WixToolset.BootstrapperApplications.wixext -d "Version=$version" -d "MsiPath=$msi" ./installer/setup.wxs -o $output
Check 'Build offline bundle'
& wix burn extract $output -o $work
Check 'Extract offline bundle'
$files = @(Get-ChildItem -LiteralPath $work -Recurse -File)
if ($files.Count -ne 1 -or (Get-FileHash -LiteralPath $files[0].FullName).Hash -ne (Get-FileHash -LiteralPath $msi).Hash) {
    throw 'The bundle must contain exactly the validated MSI'
}
$sum = (Get-FileHash -LiteralPath $output).Hash.ToLowerInvariant()
[IO.File]::WriteAllText((Join-Path $drop 'SHA256SUMS.txt'), "$sum  $(Split-Path -Leaf $output)" + [char]10)

$meta = @{
    source_sha = "$(git rev-parse HEAD)"
    application_version = $version
    release_tag = $env:RELEASE_TAG
    sha256 = $sum
    status = 'unsigned preview; never publish'
}
Check 'Verify recorded source'
$meta | ConvertTo-Json | Set-Content -LiteralPath (Join-Path $drop 'BUILD.json') -Encoding utf8
