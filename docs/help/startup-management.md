# Startup management guide

Startup inventory is read-only. Mutation is intentionally narrow: registry `Run`/`RunOnce` enable, disable, add, and reversible removal are implemented; services, scheduled tasks, and startup-folder addition are not mutation targets yet.

## Review exact entries first

```powershell
wcleaner-cli autoruns list
wcleaner-cli autoruns list --match "*name*"
wcleaner-cli autoruns services --match "*name*"
wcleaner-cli autoruns tasks --match "*name*"
```

Review stable ID, name, command, source, registry view, account scope, enabled state, publisher/author evidence, and conservative protection metadata. Publisher/author metadata is display evidence, not proof of ownership or trust. Identical startup names can exist in different scopes or registry views, so use the exact stable ID.

Do not infer that a Microsoft or security entry is safe to change. Entries marked protected are conservative warnings even though service/task mutation is not implemented.

## Enable or disable one registry startup entry

```powershell
wcleaner-cli autoruns set-enabled --id <EXACT_STARTUP_ID> --disable --approve --database wcleaner-history.db
wcleaner-cli autoruns set-enabled --id <EXACT_STARTUP_ID> --enable --approve --database wcleaner-history.db
```

Omitting `--approve` stops before execution. The command re-resolves exact identity and current state before mutation, backs up only the approved startup-state value, preserves unknown trailing state bytes, writes only the enable/disable state byte, and treats an already-correct state as a no-op.

## Add one registry startup entry

```powershell
wcleaner-cli autoruns add --name <NAME> --command "<COMMAND>" --approve --database wcleaner-history.db
```

Use `--machine`, `--x86`, or `--run-once` only after deliberately selecting that scope/view. The command refuses existing or racing values, validates the exact target before touching the registry, backs up prior absence when possible, writes one string value, and preserves siblings.

## Remove one reversible startup entry

```powershell
wcleaner-cli autoruns remove --id <EXACT_STARTUP_ID> --approve --database wcleaner-history.db
```

Registry removal backs up only the approved Run value and approved StartupApproved state value before mutation. Startup-folder removal verifies that the exact approved file is still a direct child of the approved startup folder, quarantines only that file, and removes that single file. Sibling entries and unknown values are outside scope.

## Recovery rule

After any startup mutation, export operation history and reconcile unfinished operations before retrying:

```powershell
wcleaner-cli history export --database wcleaner-history.db --output history.json
wcleaner-cli recover reconcile --database wcleaner-history.db
```

A startup entry being removed or disabled does not prove a boot-time effect changed; validate reboot behavior separately in a disposable environment.

## Current limits

- Service/task mutation and startup-folder addition are not implemented.
- Startup-folder shortcut target resolution and publisher extraction remain incomplete.
- Real mutation, reboot effect, negative-control preservation, crash recovery, and exact leaf-absence rollback still require disposable VM validation.
- Do not test startup mutation on a developer or production machine.
