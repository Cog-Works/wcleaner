# Irreversible actions guide

Irreversible actions are different from routine cleanup. Routine cleanup is expected to use verified backups, journals, approval checks, and recovery. Permanent deletion or evidence erasure is intentionally outside that recoverable path.

## Treat these as irreversible

- permanent file or folder deletion;
- evidence erasure or overwriting;
- free-space wiping when implemented;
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

## Current implementation state

The repository currently has only a narrowly scoped regular-file erasure primitive. It is not exposed through the CLI, GUI, approval engine, or elevated worker. Directory recursion, free-space wiping, alternate-stream erasure, metadata scrubbing, and production confirmation flows are not implemented. Do not represent the current primitive as a complete evidence-erasure feature.
