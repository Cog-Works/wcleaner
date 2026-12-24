# Standard uninstall guide

Use the standard uninstall workflow for a program that has a valid vendor uninstaller. It is intentionally staged: identify the exact inventory entry, review the proposed scope, then explicitly approve execution.

## 1. Identify the exact entry

```powershell
wcleaner-cli inventory list --match "*program name*"
wcleaner-cli inventory details --stable-id <STABLE_ID>
```

Use the stable ID, not the display name, for later commands. Check the publisher, install location, uninstall command, account scope, hidden/system-component flags, and registry view before continuing. If multiple entries look similar, stop and resolve the ambiguity instead of guessing.

## 2. Preview the operation

```powershell
wcleaner-cli uninstall plan --stable-id <STABLE_ID>
```

Review the resolved vendor uninstall command and the proposed automatic/manual-review cleanup scope. Add an exclusion only when you understand what it protects:

```powershell
wcleaner-cli uninstall plan --stable-id <STABLE_ID> --exclude "C:\\Path\\To\\Preserve"
```

Use `--all-user-profiles` only when the leftover evidence should include other local profiles. Higher scan intensity broadens review scope; it does not make uncertain ownership safe to delete.

## 3. Approve execution

```powershell
wcleaner-cli uninstall execute --stable-id <STABLE_ID> --database wcleaner-history.db --approve
```

Omitting `--approve` stops before mutation. The workflow revalidates the target, performs recovery preflight, journals the operation, and uses the elevated worker only for approved privileged steps.

Do not add `--approve-automatic-cleanup` unless you reviewed the exact automatic cleanup targets in the preview. Manual-review, protected, shared, redirected, or ambiguous items are not cleanup consent.

If the uninstaller has no digital signature, the command stops before starting anything, because Windows cannot confirm who made it. If you trust the program, repeat the command with `--allow-unsigned-uninstaller`. The desktop app asks for a second confirmation instead. An uninstaller whose signature is present but bad is always refused.

## 4. If the operation is interrupted

Do not repeat the uninstall blindly. Reconcile the same history database first:

```powershell
wcleaner-cli recover reconcile --database wcleaner-history.db
```

Then inspect operation history and resume only the intended unfinished operation:

```powershell
wcleaner-cli history export --database wcleaner-history.db --output history.json
wcleaner-cli recover resume --database wcleaner-history.db --operation-id <OPERATION_ID> --approve
```

Ctrl-C is cooperative. It cannot undo an already running vendor uninstaller or an in-flight file operation; the journal records the honest state and recovery must complete before treating the operation as finished.

## Safety reminders

- Vendor uninstallers can change or remove data outside WCleaner's control. WCleaner backups do not reverse vendor uninstaller behavior.
- Automatic cleanup is not proof that every leftover belongs exclusively to the target.
- Do not use forced cleanup merely because a vendor uninstaller fails; forced cleanup is a separate workflow with different evidence requirements.
- Real destructive validation is still limited to disposable VM fixtures. Do not treat the implementation as fully qualified on production machines yet.
