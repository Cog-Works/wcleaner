# Standalone Setup EXE

The regular CI job still packages an unsigned MSI smoke artifact. The separate
standalone preview workflow builds the versioned Windows x64 offline Inno Setup
EXE, validates the embedded binaries, and does not run the package on CI.

Merging releases nothing. Starting `Release WCleaner` in GitHub Actions on protected
`main`, after ci has passed for its newest commit, allocates a lightweight version tag and explicitly dispatches the Setup workflow against that exact SHA.
The explicit dispatch matters: tags created with `GITHUB_TOKEN` do not fire a
second workflow. PRs, tag pushes and manual dispatches without the explicit
`publish_pre_release` option still produce **lab-only** artifacts. Legacy builds
whose `BUILD.json` says `unsigned preview; never publish` are not eligible for
this path. The new path only accepts versions after `v1.2.5`.

Publication is a separate job that checks the protected `main` tip and tag before
writing. It verifies the immutable same-run/attempt Actions archive and SHA-256,
its version and source manifest, and its Setup checksum sidecar. It creates only
an **unsigned standalone GitHub pre-release**, with the versioned `-UNSIGNED.exe`,
`SHA256SUMS.txt` and `BUILD.json`. It never marks the pre-release Latest, changes an
existing draft or release, or publishes to the Store or updater. If `main` advances
while the Setup runs, the older build remains an Actions artifact instead of being
published. A Windows unknown-publisher warning is expected for these test builds.
Test in a disposable environment and do not use the unsigned package as a regular
release.

Production still requires a reviewed protected-main revision and green CI, an
approved public-trust Authenticode provider, isolated signing-key access and RFC
3161 timestamps. Sign the payload PEs and final Setup, verify the pinned signer and
exact bytes, and qualify signed clean install, upgrade, repair and uninstall on
disposable supported Windows VMs without real cleanup. Microsoft Store MSIX signing
cannot sign the standalone EXE.
