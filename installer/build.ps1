# Build the WCleaner MSI installer. Requires: .NET SDK at C:\dotnet (or on
# PATH), exactly WiX 6.0.2 as a dotnet global tool (wix 7+ carries a
# commercial OSMF EULA; v6 is plain open source). Produces installer\wcleaner.msi (x64).
#
# Signed output is the default contract. Use -AllowUnsigned only for local
# authoring smoke tests; unsigned packages must never be published as update
# artifacts. -TimestampUrl may be supplied for production signing so signatures
# remain verifiable after certificate expiry.
param(
    [string]$SignCertThumbprint = '',
    [string]$TimestampUrl = '',
    [switch]$AllowUnsigned
)

$ErrorActionPreference = 'Stop'
$env:PATH = "C:\dotnet;$env:USERPROFILE\.dotnet/tools;$env:USERPROFILE\.cargo\bin;$env:PATH"
if (Test-Path 'C:\dotnet\dotnet.exe') {
    $env:DOTNET_ROOT = 'C:\dotnet'
}

function Assert-NativeSuccess {
    param([Parameter(Mandatory=$true)][string]$Description)
    if ($LASTEXITCODE -ne 0) {
        throw "$Description failed with exit code $LASTEXITCODE"
    }
}

function Require-Command {
    param([Parameter(Mandatory=$true)][string]$Name)
    if (-not (Get-Command $Name -ErrorAction SilentlyContinue)) {
        throw "required build command '$Name' is unavailable"
    }
}

function Assert-X64PortableExecutable {
    param([Parameter(Mandatory=$true)][string]$Path)
    $name = Split-Path -Leaf $Path
    $bytes = [System.IO.File]::ReadAllBytes($Path)
    if ($bytes.Length -lt 0x40 -or $bytes[0] -ne 0x4D -or $bytes[1] -ne 0x5A) {
        throw "$name is not a valid x64 PE binary"
    }
    $peOffset = [int][BitConverter]::ToUInt32($bytes, 0x3C)
    if ($peOffset -lt 0x40 -or ($peOffset + 6) -ge $bytes.Length -or
        $bytes[$peOffset] -ne 0x50 -or $bytes[$peOffset + 1] -ne 0x45 -or
        $bytes[$peOffset + 2] -ne 0 -or $bytes[$peOffset + 3] -ne 0) {
        throw "$name is not a valid x64 PE binary"
    }
    $machine = [BitConverter]::ToUInt16($bytes, $peOffset + 4)
    if ($machine -ne 0x8664) {
        throw "$name is not an x64 PE binary (machine type 0x$([Convert]::ToString($machine, 16)))"
    }
}

if ($SignCertThumbprint -and ($SignCertThumbprint -notmatch '^[0-9A-Fa-f]{40}$')) {
    throw '-SignCertThumbprint must be a 40-character SHA-1 certificate thumbprint'
}
if ($TimestampUrl -and ($TimestampUrl -notmatch '^https?://')) {
    throw '-TimestampUrl must be an absolute http(s) timestamp authority URL'
}
if ($SignCertThumbprint -and $AllowUnsigned) {
    throw '-SignCertThumbprint and -AllowUnsigned are contradictory; choose explicit signing or explicit unsigned smoke-test consent'
}
if ($TimestampUrl -and -not $SignCertThumbprint) {
    throw '-TimestampUrl is meaningful only with -SignCertThumbprint because unsigned packages are never signed or timestamped'
}

Require-Command cargo
Require-Command wix

$wixVersion = ([string](& wix --version | Select-Object -First 1)).Trim()
Assert-NativeSuccess 'wix --version'
if ($wixVersion -notmatch '^6\.0\.2(\+|$)') {
    throw "WiX 6.0.2 is required for a reproducible open-source-licensed build; found '$wixVersion'. WiX 7+ carries a different commercial OSMF EULA."
}

$repo = Split-Path -Parent $PSScriptRoot
Push-Location $repo
$priorTargetFlags = $env:CARGO_TARGET_X86_64_PC_WINDOWS_MSVC_RUSTFLAGS
try {
    # A clean PC must not need a separately installed VC++ redistributable.
    # The target-specific setting leaves build tools and proc macros alone.
    $env:CARGO_TARGET_X86_64_PC_WINDOWS_MSVC_RUSTFLAGS = "$priorTargetFlags -Ctarget-feature=+crt-static".Trim()
    cargo build --locked --release --target x86_64-pc-windows-msvc -p wcleaner-cli -p wcleaner-desktop -p wcleaner-elevated-worker
    Assert-NativeSuccess 'cargo build'

    if (Test-Path "$PSScriptRoot\bin") {
        $binItem = Get-Item "$PSScriptRoot\bin" -Force -ErrorAction Stop
        if ($binItem.PSIsContainer -and
            (($binItem.Attributes -band [System.IO.FileAttributes]::ReparsePoint) -eq [System.IO.FileAttributes]::ReparsePoint)) {
            # Reparse points are generated-output links, not payload trees.
            # Delete only the link; recursive removal must never cross into a
            # junction/symlink target outside the installer staging directory.
            [System.IO.Directory]::Delete("$PSScriptRoot\bin", $false)
        } elseif ($binItem.PSIsContainer) {
            Remove-Item "$PSScriptRoot\bin" -Recurse -Force -ErrorAction Stop
        } else {
            Remove-Item "$PSScriptRoot\bin" -Force -ErrorAction Stop
        }
    }
    New-Item -ItemType Directory -Force -Path "$PSScriptRoot\bin" | Out-Null
    Copy-Item target\x86_64-pc-windows-msvc\release\wcleaner-cli.exe, target\x86_64-pc-windows-msvc\release\wcleaner-desktop.exe, target\x86_64-pc-windows-msvc\release\wcleaner-elevated-worker.exe "$PSScriptRoot\bin\" -ErrorAction Stop
    foreach ($payload in Get-ChildItem "$PSScriptRoot\bin\*.exe") {
        Assert-X64PortableExecutable -Path $payload.FullName
    }

    # Sign the binaries before packaging. Production updates verify signer
    # identity, and Authenticode on the payload binaries (not only the MSI
    # wrapper) is required for the signed-update contract. An explicit
    # thumbprint is required for reproducible signed release builds. Without
    # one the build never guesses a certificate; unsigned output requires
    # explicit -AllowUnsigned consent.
    $signtool = Get-ChildItem 'C:\Program Files (x86)\Windows Kits\10\bin\*\x64\signtool.exe' -ErrorAction SilentlyContinue |
        Select-Object -Last 1 -ExpandProperty FullName

    if ($signtool -and $SignCertThumbprint) {
        $now = Get-Date
        $cert = Get-ChildItem Cert:\CurrentUser\My -CodeSigningCert |
            Where-Object { $_.Thumbprint -ieq $SignCertThumbprint } |
            Select-Object -First 1
        if (-not $cert) {
            throw "no CurrentUser code-signing certificate matches thumbprint $SignCertThumbprint"
        }
        if (-not $cert.HasPrivateKey) {
            throw "code-signing certificate $($cert.Thumbprint) has no usable private key"
        }
        if ($cert.NotBefore -gt $now -or $cert.NotAfter -lt $now) {
            throw "code-signing certificate $($cert.Thumbprint) is outside its validity period"
        }
    } else {
        $cert = $null
    }

    function Invoke-SignTool {
        param(
            [Parameter(Mandatory=$true)][string]$Path,
            [Parameter(Mandatory=$true)][string]$Description
        )
        $signArgs = @('sign', '/fd', 'SHA256', '/sha1', $cert.Thumbprint)
        if ($TimestampUrl) {
            $signArgs += @('/tr', $TimestampUrl, '/td', 'SHA256')
        }
        $signArgs += $Path
        & $signtool @signArgs | Out-Null
        Assert-NativeSuccess "signtool sign for $Description"
    }

    $signingAvailable = [bool]($cert -and $signtool)
    if ($signingAvailable) {
        foreach ($f in Get-ChildItem "$PSScriptRoot\bin\*.exe") {
            Invoke-SignTool -Path $f.FullName -Description $f.Name
        }
        Write-Output "binaries signed with $($cert.Subject) ($($cert.Thumbprint))"
    } elseif (-not $AllowUnsigned) {
        throw 'no usable pinned code-signing certificate or signtool; pass -SignCertThumbprint or rerun with -AllowUnsigned only for a local unsigned smoke-test package'
    } else {
        Write-Output 'WARNING: -AllowUnsigned selected; package will be unsigned and must not be published'
    }

    # Reproducible versioning: the MSI package version always derives from the
    # workspace crate version, never a hand-edited constant, so the installed
    # payload and the update-completion contract can never silently drift apart.
    $crateVersion = (Select-String -Path "$repo\Cargo.toml" -Pattern '^version = "([^"]+)"' | Select-Object -First 1).Matches[0].Groups[1].Value
    if (-not $crateVersion) {
        throw 'workspace crate version could not be read from Cargo.toml'
    }
    if ($crateVersion -notmatch '^\d+\.\d+\.\d+$') {
        throw "workspace crate version $crateVersion is not a numeric three-part MSI version"
    }
    $stamped = Get-Content "$PSScriptRoot\wcleaner.wxs" -Raw
    $stamped = $stamped -replace 'Version="0\.1\.0"', "Version=`"$crateVersion`""
    Set-Content "$PSScriptRoot\wcleaner.stamped.wxs" $stamped -NoNewline

    # Never let an artifact from an earlier build satisfy the non-empty-output
    # or database validation below. Locked generated output is a hard failure
    # rather than a silent stale-output risk.
    foreach ($generated in "$PSScriptRoot\wcleaner.msi", "$PSScriptRoot\wcleaner.wixpdb") {
        if (Test-Path $generated) {
            Remove-Item $generated -Force -ErrorAction Stop
        }
    }

    # wix resolves the wxs-relative binary paths against the process working
    # directory, not the wxs location — build from the installer directory.
    Push-Location $PSScriptRoot
    try {
        wix build -arch x64 "$PSScriptRoot\wcleaner.stamped.wxs" -o "$PSScriptRoot\wcleaner.msi"
        Assert-NativeSuccess 'wix build'
        $msi = Get-Item "$PSScriptRoot\wcleaner.msi" -ErrorAction SilentlyContinue
        if (-not $msi -or $msi.Length -eq 0) {
            throw 'wix reported success but did not produce a non-empty wcleaner.msi'
        }
        & "$PSScriptRoot\check_msi.ps1" -MsiPath $msi.FullName -ExpectedVersion $crateVersion
    } finally {
        Pop-Location
        Remove-Item "$PSScriptRoot\wcleaner.stamped.wxs" -ErrorAction SilentlyContinue
    }

    if ($signingAvailable) {
        try {
            Invoke-SignTool -Path "$PSScriptRoot\wcleaner.msi" -Description 'wcleaner.msi'
        } catch {
            Remove-Item "$PSScriptRoot\wcleaner.msi" -Force -ErrorAction SilentlyContinue
            throw
        }
    }
    Write-Output "built $PSScriptRoot\wcleaner.msi"
} finally {
    $env:CARGO_TARGET_X86_64_PC_WINDOWS_MSVC_RUSTFLAGS = $priorTargetFlags
    Pop-Location
}
