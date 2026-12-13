# Startup recovery guide

Startup changes can affect sign-in, services, scheduled tasks, and application behavior. Treat startup management as a targeted recovery workflow, not a bulk cleanup shortcut.

## Review before changing anything

Inventory is read-only and may include registry Run/RunOnce entries in both registry views, startup folders, services, and scheduled tasks. Use exact stable IDs rather than display names because names can collide across scopes and architectures.

Narrow registry startup mutations currently require explicit approval:

```powershell
wcleaner-cli autoruns set-enabled --id <STARTUP_ID> --disable --approve
wcleaner-cli autoruns set-enabled --id <STARTUP_ID> --enable --approve
```

Removal is narrower than uninstalling an application:

```powershell
wcleaner-cli autoruns remove --id <STARTUP_ID> --approve
```

Services and scheduled tasks are rejected rather than guessed. Do not work around that rejection by editing them manually unless you understand the service or task independently.

## Recovery expectations

Before mutation, the workflow re-resolves the exact approved identity and current binary state. For supported entries it backs up only the approved value or startup file scope, then changes that scope. Selective registry rollback restores original approved values where possible and preserves sibling values and subkeys.

Recovery does not mean the system returns to the exact pre-change boot state. Applications may already have run, written state, registered services, or performed their own repair actions.

## If the machine or operation restarts

1. Do not repeat a mutation blindly.
2. Inspect operation history and recovery state first.
3. Verify the backup associated with the operation before attempting rollback.
4. Resume or roll back only the operation being recovered; do not broaden scope to unrelated startup entries.
5. Treat cancellation or reboot interruption as incomplete unless the operation record explicitly reports success.

## Validation limits

Real startup mutation, reboot-effect validation, negative-control preservation, and crash-resume restoration require disposable Windows VM fixtures. They must not be tested on a developer machine. Current repository evidence is parser, unit, worker, and synthetic-fixture evidence, not proof of safe real reboot behavior.
