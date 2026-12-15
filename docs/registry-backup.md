# Registry backup and recovery

Implementation anchors: `wcleaner-backup::registry`, `wcleaner_windows::WindowsRegistryBackupIo`, and `wcleaner_windows::WindowsRegistryHiveIo`

WCleaner separates **per-key / selective-value registry backups** (`<vault>/registry-backups/<backup_id>/`) from **full registry hive backups** (`<vault>/registry-hive-backups/<backup_id>/`) so operators and tooling can unambiguously distinguish granular cleanup rollback records from whole-hive disaster-recovery snapshots.

## Per-key and selective-value snapshots

Per-key and selective-value backups use typed snapshots rather than `.reg` text exports. Format version 3 records the selected registry view (`x64`/`x86`), key path, machine fingerprint, account identity, per-key security descriptor (SDDL permissions), SHA-256 snapshot hash, format version, operation ID, and timestamp. Version 1 and version 2 manifests remain readable for backward compatibility.

### Guarantees

- Backup IDs are restricted to lowercase alphanumeric, hyphen, and underscore characters before vault paths are formed, and directory names must match their manifest ID.
- Snapshots preserve strings, expandable strings (`REG_EXPAND_SZ`), multi-strings (`REG_MULTI_SZ`), DWORD/QWORD values, binary values (`REG_BINARY`), unknown value types (original numeric type and raw bytes), nested keys, registry-view identity, and key security descriptors (SDDL).
- Backup verification fails closed on missing, corrupt, altered, wrong-view, or wrong-key snapshots.
- Serialized snapshot plus manifest bytes are preflighted through the configured disk-space probe before a staging directory is created.
- Restoration rejects backups from another machine fingerprint (`WrongMachine`) before writing.
- The Windows adapter enumerates within explicit depth and entry bounds, captures key SDDL via `GetSecurityInfo(SE_REGISTRY_KEY)`, and restores keys inside a Kernel Transaction Manager transaction (`RegDeleteKeyTransactedW` + transacted create/write) followed by SDDL restoration via `SetSecurityInfo`.
- Selective registry-value backups store only approved value snapshots inside the parent key identity, distinguishing present values from values absent at backup time. Selective restore writes present values and deletes values that were absent originally without deleting sibling values or subkeys.
- Registry backup creation is retry-safe: an existing verified backup for the same operation/key is reused and never overwritten by a later partial state.

## Protected full registry hive backups and rehearsal

Full registry hive backups export whole registry hives into `<vault>/registry-hive-backups/<backup_id>/`:

- `manifest.json` (`RegistryHiveBackupManifest`, `format_version: 1`) records `backup_id`, `operation_id`, `kind` (`full` or `synthetic_rehearsal`), `machine_fingerprint`, `account`, `created_epoch_seconds`, and the list of `hives` (`RegistryHiveArtifact`).
- Each hive artifact records `hive_name`, `source_key_path`, `view`, `relative_file` (`hives/<name>.hiv`), `format` (`windows_regf` or `synthetic_hive`), exact `size_bytes`, exact `sha256`, and root `security_descriptor_sddl` when available.
- Default full backup targets cover `HKLM\SYSTEM`, `HKLM\SOFTWARE`, `HKLM\SAM`, `HKLM\SECURITY`, `HKU\.DEFAULT`, and `HKCU`.
- On Windows, `WindowsRegistryHiveIo` enables `SeBackupPrivilege` and exports each hive via `RegSaveKeyExW(..., REG_LATEST_FORMAT)` to a binary `regf` hive file. Verification checks manifest schema, `backup_id` binding, non-traversal `hives/*.hiv` paths, exact byte length, exact SHA-256, and the `regf` magic header.
- Whole-hive recovery rehearsal (`backup rehearse-hives --backup-id <id> --rehearsal-root <disposable-key>`) verifies the backup, rejects corrupt or wrong-machine backups before touching the registry, and refuses live OS hive roots (`HKLM`, `HKLM\SYSTEM`, `HKLM\SOFTWARE`, `HKLM\SAM`, `HKLM\SECURITY`, `HKCU`, `HKU\.DEFAULT`, etc.). On Windows it enables `SeRestorePrivilege` and restores into the disposable rehearsal key via `RegRestoreKeyW(..., REG_FORCE_RESTORE)`.
- CLI surface: `backup list-hives`, `backup create-hives`, `backup verify-hives`, `backup rehearse-hives`, and `backup purge-hives`.
- Elevated worker surface: `PrivilegedOperation::BackupRegistryHives` and `PrivilegedOperation::RehearseRegistryHiveRecovery` bound to the protected vault (`C:\ProgramData\WCleaner\BackupVault`).

## Offline Recovery (Windows Recovery Environment / WinRE)

Live Windows locks core system hives (`SYSTEM`, `SOFTWARE`, `SAM`, `SECURITY`, `DEFAULT`), so restoring a full machine registry backup after an unbootable failure must be performed **offline** from Windows Recovery Environment (WinRE) or Windows installation media.

### Safety warnings before restoring offline

- **Never restore hives from a different machine.** Check `machine_fingerprint` and `account` in `manifest.json` first. Applying another machine's `SYSTEM`, `SAM`, or `SECURITY` hive will break hardware drivers, machine SIDs, and local authentication.
- **Restoring registry hives does not reinstall removed files.** Vendor uninstallers and deleted binaries are not reversed by registry hive restoration alone.
- **Have your BitLocker recovery key ready** if the OS volume is encrypted.

### Step-by-step WinRE procedure

1. Boot into **Windows Recovery Environment (WinRE)** (or Windows installation media -> *Repair your computer*) and open **Troubleshoot -> Advanced options -> Command Prompt**.
2. Identify the offline Windows volume letter (WinRE often assigns `D:` instead of `C:`):
   ```cmd
   diskpart
   list volume
   exit
   ```
   Replace `<OS>` below with the volume letter that contains `\Windows` and `\ProgramData\WCleaner\BackupVault`.
3. Inspect the target backup manifest and confirm `format_version`, `machine_fingerprint`, `account`, and `created_epoch_seconds`:
   ```cmd
   type <OS>:\ProgramData\WCleaner\BackupVault\registry-hive-backups\<backup_id>\manifest.json
   ```
4. Verify the SHA-256 hash of every `.hiv` file you plan to restore against the `sha256` field in `manifest.json` before copying anything. **Abort immediately if any hash or file size does not match.**
   ```cmd
   certutil -hashfile <OS>:\ProgramData\WCleaner\BackupVault\registry-hive-backups\<backup_id>\hives\hklm_system.hiv SHA256
   certutil -hashfile <OS>:\ProgramData\WCleaner\BackupVault\registry-hive-backups\<backup_id>\hives\hklm_software.hiv SHA256
   certutil -hashfile <OS>:\ProgramData\WCleaner\BackupVault\registry-hive-backups\<backup_id>\hives\hklm_sam.hiv SHA256
   certutil -hashfile <OS>:\ProgramData\WCleaner\BackupVault\registry-hive-backups\<backup_id>\hives\hklm_security.hiv SHA256
   certutil -hashfile <OS>:\ProgramData\WCleaner\BackupVault\registry-hive-backups\<backup_id>\hives\hku_default.hiv SHA256
   ```
5. Preserve the current offline hive files (and their `.LOG1`/`.LOG2` sidecars) before replacing them:
   ```cmd
   mkdir <OS>:\Windows\System32\Config\RegBack-PreRestore
   copy <OS>:\Windows\System32\Config\SYSTEM* <OS>:\Windows\System32\Config\RegBack-PreRestore\
   copy <OS>:\Windows\System32\Config\SOFTWARE* <OS>:\Windows\System32\Config\RegBack-PreRestore\
   copy <OS>:\Windows\System32\Config\SAM* <OS>:\Windows\System32\Config\RegBack-PreRestore\
   copy <OS>:\Windows\System32\Config\SECURITY* <OS>:\Windows\System32\Config\RegBack-PreRestore\
   copy <OS>:\Windows\System32\Config\DEFAULT* <OS>:\Windows\System32\Config\RegBack-PreRestore\
   ```
6. Copy the verified hive files from the backup vault into `<OS>:\Windows\System32\Config\`:
   ```cmd
   set BACKUP=<OS>:\ProgramData\WCleaner\BackupVault\registry-hive-backups\<backup_id>\hives
   copy /Y "%BACKUP%\hklm_system.hiv" <OS>:\Windows\System32\Config\SYSTEM
   copy /Y "%BACKUP%\hklm_software.hiv" <OS>:\Windows\System32\Config\SOFTWARE
   copy /Y "%BACKUP%\hklm_sam.hiv" <OS>:\Windows\System32\Config\SAM
   copy /Y "%BACKUP%\hklm_security.hiv" <OS>:\Windows\System32\Config\SECURITY
   copy /Y "%BACKUP%\hku_default.hiv" <OS>:\Windows\System32\Config\DEFAULT
   ```
   Remove stale transaction logs for the replaced hives (now safely copied in `RegBack-PreRestore`) so the kernel loads the clean restored hives on boot:
   ```cmd
   del /F /Q <OS>:\Windows\System32\Config\SYSTEM.LOG*
   del /F /Q <OS>:\Windows\System32\Config\SOFTWARE.LOG*
   del /F /Q <OS>:\Windows\System32\Config\SAM.LOG*
   del /F /Q <OS>:\Windows\System32\Config\SECURITY.LOG*
   del /F /Q <OS>:\Windows\System32\Config\DEFAULT.LOG*
   ```
7. If restoring the per-user hive (`hkcu.hiv`), first back up `<OS>:\Users\<Account>\NTUSER.DAT*` and then copy `hkcu.hiv` over `<OS>:\Users\<Account>\NTUSER.DAT` for the exact user account recorded in `manifest.json`.
8. Exit Command Prompt and restart into Windows.

## Remaining verification gaps

- Live Windows VM validation of `WindowsRegistryBackupIo` KTM transactional restore + SDDL application and `WindowsRegistryHiveIo` (`RegSaveKeyExW` / `RegRestoreKeyW`) against disposable registry fixtures and a disposable WinRE offline recovery boot drill is required before closing WC-16 / `RP-063`.
- Registry key class names remain uncaptured.
- Wrong-machine override UX remains intentionally absent (wrong-machine backups are rejected fail-closed).
