# Revo Uninstaller Pro 5.5.6 parity matrix

Matrix version: `2026-12-13-draft.1`  
Reference product: Revo Uninstaller Pro **5.5.6** (desktop edition), release notes dated 2026-12-01  
Reference manual: <https://www.revouninstaller.com/online-manual/> captured 2026-12-13  
Canonical checklist: [parity-matrix.tsv](parity-matrix.tsv)

This is the frozen behavioral checklist for the initial implementation, not a parity claim. Rows are derived from the public 5.5.6 manual and release notes. The installed reference product is **not present on this development machine**, so `manual-derived-unverified` rows must be replayed against a licensed installed copy in the fixture lab before release qualification. Portable-only behavior is out of scope unless a row explicitly says otherwise.

## Rules

- Every row has a stable `RP-xxx` test ID, reference version, target platform, reproducible input, expected result, evidence state, source, and implementing/gap issue.
- Windows 10/11 x64 is the first qualification platform. Windows 7/8/8.1, x86 and Server cells remain feasibility gaps rather than silently unsupported claims.
- Expected results describe observable workflow behavior, not proprietary implementation details, UI artwork, logs, databases, or catalog content.
- `manual-derived-unverified` means the public manual or release notes establish the behavior, but the licensed reference workflow still must be recorded in a resettable VM.
- Conflicting manual statements stay in the matrix as explicit gaps instead of being resolved by assumption.
- Recheck the version history before every release candidate. The 5.5.6 notes say: improved Windows Apps uninstall process, improved leftover scanning algorithms, minor bug fixes, and updated language files.

## Issue coverage anchors

- Inventory/UI: WC-12, WC-13, WC-19
- Recovery: WC-14 through WC-18
- Standard uninstall: WC-20 through WC-27
- Advanced removal: WC-30 through WC-34
- Windows apps/extensions: WC-40 through WC-44
- Tracing/catalog: WC-50 through WC-58
- Tools: WC-60 through WC-66
- CLI/personalization/release: WC-70 through WC-78
