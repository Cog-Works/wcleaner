# Build the WCleaner MSI installer. Requires: .NET SDK at C:\dotnet (or on
# PATH), WiX 6.x as a dotnet global tool (wix 7+ carries a commercial OSMF
# EULA; v6 is plain open source). Produces installer\wcleaner.msi (x64).
$ErrorActionPreference = 'Stop'
$env:PATH = "C:\dotnet;$env:USERPROFILE\.dotnet/tools;$env:PATH"
$env:DOTNET_ROOT = 'C:\dotnet'
$repo = Split-Path -Parent $PSScriptRoot
Push-Location $repo
cargo build --release -p wcleaner-cli -p wcleaner-desktop -p wcleaner-elevated-worker
New-Item -ItemType Directory -Force -Path "$PSScriptRoot\bin" | Out-Null
Copy-Item target\release\wcleaner-cli.exe, target\release\wcleaner-desktop.exe, target\release\wcleaner-elevated-worker.exe "$PSScriptRoot\bin\"
wix build -arch x64 "$PSScriptRoot\wcleaner.wxs" -o "$PSScriptRoot\wcleaner.msi"
Write-Output "built $PSScriptRoot\wcleaner.msi"
Pop-Location
