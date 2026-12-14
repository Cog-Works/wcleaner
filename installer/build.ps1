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
# Sign the binaries before packaging when a signing certificate is available:
# production updates verify signer identity, and Authenticode on the payload
# binaries (not only the MSI wrapper) is required for the signed-update contract.
$cert = Get-ChildItem Cert:\CurrentUser\My -CodeSigningCert | Select-Object -First 1
$signtool = Get-ChildItem 'C:\Program Files (x86)\Windows Kits\10\bin\*\x64\signtool.exe' -ErrorAction SilentlyContinue | Select-Object -Last 1 -ExpandProperty FullName
if ($cert -and $signtool) {
    foreach ($f in Get-ChildItem "$PSScriptRoot\bin\*.exe") {
        & $signtool sign /fd SHA256 /sha1 $cert.Thumbprint $f.FullName | Out-Null
    }
    Write-Output "binaries signed with $($cert.Subject)"
} else {
    Write-Output "WARNING: no code-signing certificate or signtool; package will be unsigned"
}
wix build -arch x64 "$PSScriptRoot\wcleaner.wxs" -o "$PSScriptRoot\wcleaner.msi"
if ($cert -and $signtool) {
    & $signtool sign /fd SHA256 /sha1 $cert.Thumbprint "$PSScriptRoot\wcleaner.msi" | Out-Null
}
Write-Output "built $PSScriptRoot\wcleaner.msi"
Pop-Location
