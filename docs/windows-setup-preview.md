# Standalone Setup EXE

The existing ci.yml packages an MSI test artifact, not an EXE.
The separate Windows standalone Setup preview workflow uses the same
versioned Cargo workspace, static CRT and validated MSI, then embeds
that MSI in an offline WiX Burn EXE. PR builds verify packaging only;
only a manual dispatch on protected main can emit the EXE artifact.

The artifact is an **unsigned lab build**, not a GitHub Release.
No private release draft is created automatically; do not distribute
the unsigned artifact as a regular release. BUILD.json records the
source SHA, version and EXE hash. Do not install on normal CI.

Production needs an approved public-trust Authenticode provider, secure
key access from an isolated runner and RFC 3161 timestamping. Sign and
verify each payload PE, then the MSI, then detach/sign/reattach the
Burn engine and sign the complete EXE. Check the pinned signer and exact
bytes, and qualify signed clean install, upgrade, repair and uninstall
on disposable supported Windows VMs (no real cleanup). Require a reviewed
protected-main release revision and green CI, confirm the proposed tag is
unused, and make a draft with exact hashes before approving its publication.
Microsoft Store MSIX signing cannot sign the standalone EXE.
