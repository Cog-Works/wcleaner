# Registry backup and recovery

Implementation anchors: `wcleaner-backup::registry` and `wcleaner_windows::WindowsRegistryBackupIo`

Registry backup uses typed snapshots rather than text exports. The vault records the selected registry view, key path, machine fingerprint, SHA-256 snapshot hash, format version, operation ID, and timestamp.

## Current guarantees

- Backup IDs are restricted to lowercase alphanumeric, hyphen, and underscore characters before vault paths are formed, and directory names must match their signed manifest ID.

- Snapshots preserve strings, expandable strings, multi-strings, DWORD/QWORD values, binary values, unknown value types, nested keys, and registry-view identity.
- Backup verification fails on missing, corrupt, altered, wrong-view, or wrong-key snapshots.
- Serialized snapshot plus manifest bytes are preflighted through the configured disk-space probe before a staging directory is created. A low-space denial prevents registry mutation; it does not eliminate the race where another consumer uses the remaining space after preflight.
- Restoration rejects backups from another machine fingerprint before writing.
- The Windows adapter enumerates within explicit depth and entry bounds.
- The restore path uses a Kernel Transaction Manager transaction: existing keys are deleted deepest-first inside the transaction, snapshot keys/values are recreated, and the transaction commits only after all writes succeed. Dropping before commit rolls back the transacted writes.
- Unknown value types round-trip with their original numeric type and raw bytes.
- In-memory tests prove binary, expandable, multi-string, Unicode, nested-key, corruption, and wrong-machine behavior without changing the development machine registry.

The elevated worker wires typed registry backup and restore operations to the same protected fixed vault (`C:\ProgramData\WCleaner\BackupVault`). Restore operations verify backup integrity, machine identity, and matching operation ID before any registry mutation.

The worker also has an exact registry deletion path that refuses root or broad hive branches, requires the target to be within the approved plan, and only runs after the relevant key backup has been staged and verified.

## Explicit gaps before WC-16 can close

- No registry mutation or whole-hive destructive recovery rehearsal has run on this development machine; those tests require a disposable VM and synthetic keys.
- ACLs, ownership, security descriptors, key classes, and hive-level files are not yet captured.
- Transactional restoration is implemented but not yet validated against real disposable-registry fixtures.
- Offline WinRE/hive recovery documentation and wrong-machine override UX remain future work.

Selective registry-value backups are now format version 2 records. They store only approved value snapshots inside the parent key identity, including an explicit distinction between present values and approved values absent at backup time. Selective restore writes present values and deletes values that were absent originally, without deleting sibling values or subkeys. Version-1 full-key backups remain readable; older builds reject format version 2 rather than misinterpreting selective records as full-key backups. Registry backup creation is retry-safe: an existing verified backup for the same operation/key is reused and never overwritten by a later partial state.
