#requires -Version 7.2
# Build an unsigned standalone preview only. Never install the output in CI.
param([switch]$AllowUnsigned, [switch]$PublicPreRelease)
$ErrorActionPreference = 'Stop'
Set-StrictMode -Version Latest
if (-not $AllowUnsigned) {
    throw 'No trusted Inno signing pipeline is configured. -AllowUnsigned is required for preview builds only.'
}
if ($PublicPreRelease -and (
    $env:GITHUB_REPOSITORY -cne 'suryavamsi6/wcleaner' -or
    $env:GITHUB_EVENT_NAME -cne 'workflow_dispatch' -or $env:GITHUB_REF -cne 'refs/heads/main' -or
    $env:GITHUB_REF_PROTECTED -cne 'true' -or $env:APPROVED_SHA -cnotmatch '^[0-9a-f]{40}$' -or
    $env:APPROVED_SHA -cne $env:GITHUB_SHA -or $env:GITHUB_RUN_ID -notmatch '^[1-9][0-9]*$' -or
    $env:GITHUB_RUN_ATTEMPT -notmatch '^[1-9][0-9]*$')) {
    throw 'Public previews require an explicit dispatch for this exact protected-main revision.'
}
function Check([string]$Step) {
    if ($LASTEXITCODE -ne 0) { throw "$Step failed ($LASTEXITCODE)" }
}
$env:CARGO_TARGET_X86_64_PC_WINDOWS_MSVC_RUSTFLAGS = '-Ctarget-feature=+crt-static'
$drop = Join-Path $PWD 'target/setup-preview'
if (Test-Path -LiteralPath $drop) { throw 'Use a clean setup preview directory' }
New-Item -ItemType Directory -Path $drop | Out-Null
$work = Join-Path ([IO.Path]::GetTempPath()) ("wcleaner-inno-" + [Guid]::NewGuid())
$payload = Join-Path $work 'payload'
$tool = Join-Path $work 'compiler'
New-Item -ItemType Directory -Path $payload | Out-Null

try {
    # Upstream is a versioned immutable release. Verify bytes before executing its compiler installer.
    $installer = Join-Path $work 'innosetup-6.7.3.exe'
    $digest = '9c73c3bae7ed48d44112a0f48e66742c00090bdb5bef71d9d3c056c66e97b732'
    Invoke-WebRequest -Uri 'https://github.com/jrsoftware/issrc/releases/download/is-6_7_3/innosetup-6.7.3.exe' -OutFile $installer
    if ((Get-FileHash -LiteralPath $installer -Algorithm SHA256).Hash.ToLowerInvariant() -ne $digest) {
        throw 'Pinned Inno Setup compiler download hash did not match upstream'
    }
    $process = Start-Process -FilePath $installer -ArgumentList @('/SP-', '/VERYSILENT', '/SUPPRESSMSGBOXES', '/NORESTART', '/CURRENTUSER', "/DIR=""$tool""") -Wait -PassThru
    if ($process.ExitCode -ne 0) { throw "Compiler install failed ($($process.ExitCode))" }
    $iscc = Join-Path $tool 'ISCC.exe'
    if (-not (Test-Path -LiteralPath $iscc -PathType Leaf)) { throw 'Verified compiler did not supply ISCC.exe' }

    cargo test --locked --target x86_64-pc-windows-msvc -p wcleaner-windows --features inno-channel update_channel::tests
    Check 'Test updater channel independently of package identity and path'
    cargo build --release --locked --target x86_64-pc-windows-msvc -p wcleaner-cli -p wcleaner-desktop -p wcleaner-elevated-worker --features wcleaner-cli/inno-channel,wcleaner-desktop/inno-channel
    Check 'Build x64 Inno-channel executables'
    foreach ($file in @('wcleaner-desktop.exe', 'wcleaner-cli.exe', 'wcleaner-elevated-worker.exe')) {
        Copy-Item -LiteralPath "target/x86_64-pc-windows-msvc/release/$file" -Destination $payload
    }
    python -B scripts/release/check_inno_setup.py $payload
    Check 'Verify PE architecture, imports and branded resources in the input payload'
    $cli = Join-Path $payload 'wcleaner-cli.exe'
    $start = [Diagnostics.ProcessStartInfo]::new($cli)
    $start.UseShellExecute = $false
    $start.RedirectStandardOutput = $true
    $start.RedirectStandardError = $true
    $start.ArgumentList.Add('update')
    $start.ArgumentList.Add('check')
    $start.ArgumentList.Add('--manifest')
    $start.ArgumentList.Add((Join-Path $work 'nonexistent-probe-manifest.json'))
    $start.ArgumentList.Add('--signer-thumbprint')
    $start.ArgumentList.Add('1111111111111111111111111111111111111111')
    $guard = [Diagnostics.Process]::Start($start)
    $stdout = $guard.StandardOutput.ReadToEndAsync()
    $stderr = $guard.StandardError.ReadToEndAsync()
    if (-not $guard.WaitForExit(15000)) { $guard.Kill($true); throw 'MSI updater gate probe timed out' }
    if ($guard.ExitCode -eq 0 -or ($stdout.Result + $stderr.Result) -notlike '*Inno Setup edition*') {
        $diagnostic = ($stdout.Result + $stderr.Result).Trim()
        throw "Branded CLI did not refuse the legacy MSI updater (exit $($guard.ExitCode)): $diagnostic"
    }

    $version = & python -B -c "import tomllib; print(tomllib.load(open('Cargo.toml','rb'))['workspace']['package']['version'])"
    Check 'Read stamped Cargo version'
    if ($version -notmatch '^[1-9]\d{0,2}\.(0|[1-9]\d{0,2})\.(0|[1-9]\d{0,4})$') { throw 'Invalid setup version' }
    if ($env:RELEASE_TAG -and $env:RELEASE_TAG -ne "v$version") { throw 'Build tag and stamped version differ' }
    $innerDrop = Join-Path $work 'inner'
    New-Item -ItemType Directory -Path $innerDrop | Out-Null
    & $iscc "/DAppVersion=$version" "/DPayload=$payload" "/DDrop=$innerDrop" "./installer/setup.iss"
    Check 'Compile Inno Modern Dark setup'
    $inner = Join-Path $innerDrop "WCleaner-$version-Setup-x64-UNSIGNED.exe"
    # The window people see. It embeds the installer above and starts it without its pages.
    $env:WCLEANER_INNER_SETUP = $inner
    cargo build --profile setup --locked --target x86_64-pc-windows-msvc -p wcleaner-setup
    Check 'Build the WCleaner setup window'
    Remove-Item Env:WCLEANER_INNER_SETUP
    $output = Join-Path $drop "WCleaner-$version-Setup-x64-UNSIGNED.exe"
    Copy-Item -LiteralPath 'target/x86_64-pc-windows-msvc/setup/wcleaner-setup.exe' -Destination $output
    python -B scripts/release/check_inno_setup.py --window $output $inner
    Check 'Verify the setup window and the installer inside it'
    $info = [Diagnostics.FileVersionInfo]::GetVersionInfo($output)
    $fixedVersion = '{0}.{1}.{2}.{3}' -f $info.FileMajorPart, $info.FileMinorPart, $info.FileBuildPart, $info.FilePrivatePart
    if ($fixedVersion -ne "$version.0") {
        throw "Setup PE fixed file version $fixedVersion, expected $version.0 (display: $($info.FileVersion))"
    }
    $signature = Get-AuthenticodeSignature -LiteralPath $output
    if ($signature.Status -ne 'NotSigned' -or $null -ne $signature.SignerCertificate) {
        throw "Setup preview must be unsigned; Authenticode status: $($signature.Status)"
    }
    $sum = (Get-FileHash -LiteralPath $output -Algorithm SHA256).Hash.ToLowerInvariant()
    [IO.File]::WriteAllText((Join-Path $drop 'SHA256SUMS.txt'), "$sum  $(Split-Path -Leaf $output)" + [char]10)
    $sha = "$(git rev-parse HEAD)"
    Check 'Verify recorded source'
    $hashes = @{}
    Get-ChildItem -LiteralPath $payload -File | ForEach-Object { $hashes[$_.Name] = (Get-FileHash -LiteralPath $_.FullName -Algorithm SHA256).Hash.ToLowerInvariant() }
    $build = @{
        source_sha = $sha
        application_version = $version
        release_tag = $env:RELEASE_TAG
        installer = 'Inno Setup 6.7.3 / Modern Dark'
        compiler_installer_sha256 = $digest
        inner_setup_sha256 = (Get-FileHash -LiteralPath $inner -Algorithm SHA256).Hash.ToLowerInvariant()
        sha256 = $sum
        staged_payload_sha256 = $hashes
        status = 'unsigned preview; never publish'
    }
    if ($PublicPreRelease) {
        if ($sha -cne $env:APPROVED_SHA) { throw 'Built revision does not match the approved revision.' }
        $build.status = 'unsigned pre-release; standalone testing only'
        $build.publication = 'github-prerelease-only'
        $build.repository = $env:GITHUB_REPOSITORY
        $build.run_id = $env:GITHUB_RUN_ID
        $build.run_attempt = $env:GITHUB_RUN_ATTEMPT
        $build.setup_file_version = $fixedVersion
        $build.authenticode = 'NotSigned'
    }
    $build | ConvertTo-Json | Set-Content -LiteralPath (Join-Path $drop 'BUILD.json') -Encoding utf8
} finally {
    if (Test-Path -LiteralPath $payload) { Remove-Item -Recurse -Force -LiteralPath $payload }
}
