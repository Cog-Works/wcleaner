# Irreversible actions guide

Irreversible actions are different from routine cleanup. Routine cleanup is expected to use verified backups, journals, approval checks, and recovery. Permanent deletion or evidence erasure is intentionally outside that recoverable path.

## Treat these as irreversible

- permanent file or folder deletion;
- evidence erasure or overwriting;
- free-space wiping;
- purging backups;
- deleting trace logs or operation evidence needed for rollback;
- any action whose confirmation says recovery is unavailable.

A vendor uninstall itself may also make irreversible application changes. WCleaner backup and registry rollback do not imply that those vendor changes can be undone.

## Before confirming

1. Read the exact target identity, path, account scope, and size.
2. Confirm the item is not shared, protected, redirected, or merely similar in name.
3. Preserve any data you may need outside the target location.
4. Confirm whether a backup exists. If the action is labeled irreversible, assume no backup will be created.
5. Use the narrowest target possible. Do not broaden a selection to finish faster.
6. Keep unrelated negative controls in mind: similarly named files, sibling registry values, and other users' data must not be affected.

## Media and platform limits

Multi-pass overwriting is not a guarantee of physical erasure on SSDs, flash media, copy-on-write file systems, compressed/deduplicated volumes, or devices with wear leveling. Metadata, backups, volume snapshots, thumbnails, indexes, and cloud copies may survive elsewhere.

## Secure deletion review workflow

The CLI exposes a narrow irreversible secure-deletion workflow for a specifically approved file or tree. Always inspect it first:

```powershell
wcleaner-cli secure-delete --path <PATH> --scan-only
```

Review the exact target type, size/content summary, local drive type, pass count, approval fingerprint, and policy blockers. If the target is absent on a supported unambiguous local device, the command reports that explicitly; do not treat absence as proof that it was erased.

Mutation requires the unchanged review fingerprint plus explicit irreversible consent:

```powershell
wcleaner-cli secure-delete --path <PATH> --passes 1 --confirm-irreversible --approval-fingerprint <FINGERPRINT> --database wcleaner-history.db
```

Targets inside protected user-data locations additionally require `--allow-user-data`. Windows system paths, volume roots, redirected/network paths (including reparse-point ancestry and substituted drive aliases), non-canonical drive-relative, dot-segment, alternate-stream, trailing-dot/space, or reserved-device-name paths, unknown or unavailable devices, and unsupported media are rejected. If content, type, or tree state changes after review, the fingerprint check fails before mutation; run `--scan-only` again rather than reusing the old fingerprint.

The operation intentionally creates no recoverable backup. Output states that recovery is unavailable and that overwriting is not a physical-erasure guarantee.

## Free-space wipe review workflow

Free-space wiping is a separate irreversible workflow for previously deleted data. Review the explicitly selected volume and media limits first:

```powershell
wcleaner-cli wipe free-space --drive <DRIVE> --scan-only
```

Review the media type, free-space margin, pass count, workspace, blocking reasons, and limitations. Mutation requires a separate explicit `--confirm-irreversible`; it never creates a recoverable backup and never deletes live files.

## Current implementation state

The current workflow is deliberately narrow. It is not a complete evidence-erasure product: alternate-stream scrubbing, metadata scrubbing, thumbnail/index/cloud-copy removal, and physical media guarantees remain outside scope. A narrow free-space wipe CLI exists and now uses a typed journaled elevated-worker operation with progress/cancellation evidence. Disposable-volume evidence has validated margin behavior, cancellation honesty, shadow-copy retention limitations, and hard worker-process-kill recovery, but physical removable-media evidence, SSD/TRIM evidence, true power-loss evidence, and cancellation inside one large kernel write remain missing. Real destructive validation still requires disposable volumes and synthetic data; never test this workflow against production data.
