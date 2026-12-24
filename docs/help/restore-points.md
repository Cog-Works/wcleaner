# Restore point preflight guide

In the app, tick **Create a Windows restore point first** in the uninstall review. It is off until you turn it on, and WCleaner remembers your choice. The command line always tries to create one. A restore point is a safety net, not a guarantee that an uninstall can be completely reversed.

## How preflight behaves

Creation happens through a typed elevated-worker operation, not an arbitrary elevated command. A successful API return is only a request: the worker independently checks System Restore inventory, and the default policy requires output classified as `verified_new`. Failure, disabled System Protection, throttled/reused points, or a point that cannot be verified as new stops the uninstall by default.

If preflight fails and you understand the reduced protection, some uninstall commands allow:

```powershell
--allow-restore-point-unavailable
```

Use that flag only after deliberately accepting that there may be no usable Windows restore point for the operation. It is not a general approval flag and does not replace target review, backup verification, or `--approve`.

## What a restore point does not prove

- It does not prove the vendor uninstaller can be reversed.
- It does not preserve personal files or every application-data change.
- It does not replace file/registry backups or operation history.
- It does not prove the restore point was enumerated successfully unless the operation output explicitly reports such verification.
- It does not make repeated or broad cleanup safe.

## If creation fails

Stop and inspect the exact error. Check whether System Protection is enabled for the relevant drive using normal Windows recovery settings. Do not run arbitrary elevation or repair commands from WCleaner. Reattempt only after the underlying system condition is understood.

## Current limits

Restore-point success, disabled/throttled behavior, enumeration proof, and OS-version differences still require disposable VM validation. No restore point is created during read-only planning or scans.
