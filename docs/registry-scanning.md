# Registry leftover scanning

Implementation anchors: `wcleaner-scanner` scan logic and `wcleaner_windows::WindowsRegistryProvider`

Registry scanning is read-only. It enumerates explicitly supplied roots in a selected 32-bit or 64-bit registry view and returns typed key/value candidates, parent context, ownership/exclusion reasons, and unreadable-key issues.

## Scope and matching rules

- Callers must supply each root with ownership evidence; scanning is not a machine-wide registry crawl.
- An owned key root can produce key candidates within the configured depth and entry bounds.
- A shared key never becomes a candidate merely because one owned value is inside it. Only values whose names or string data match supplied product/install terms become value candidates.
- Custom exclusion branches are skipped before traversal.
- Missing, unreadable, or out-of-scope keys are reported as issues without guessing.
- Cancellation and entry truncation are explicit report states, never success states.
- Both registry views use the same scanning logic through the narrow Windows registry adapter.

## Root derivation

Registered uninstall keys become high-confidence owned roots. Startup `Run`/`RunOnce` keys remain shared roots and only matching product, publisher, or display-name values can become candidates. Machine-scope entries scan machine startup keys; current-user entries scan current-user startup keys. Per-account opt-in for additional users remains a fixture/UI requirement.

## Current coverage

In-memory tests cover the shared-key owned-value case, unreadable keys, exclusions, cancellation, deterministic behavior, and traversal bounds. A read-only smoke scan of the machine uninstall key succeeds. Per-account opt-in, redirected hive fixtures, and destructive registry round-trips remain disposable-VM validation work and do not run on the development machine.
