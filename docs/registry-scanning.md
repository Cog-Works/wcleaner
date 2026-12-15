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
- Both registry views use the same scanning logic through the narrow Windows registry adapter. Machine-scope uninstall/shared roots are now enumerated in both `x64` and `x86` views rather than only the view recorded at install registration; candidates retain their exact view identity so same-looking paths in different views are not deduplicated away. Current-user-only roots are not duplicated because the 32/64-bit redirection distinction is machine-hive-specific.

## Root derivation

Registered uninstall keys become high-confidence owned roots. Startup `Run`/`RunOnce` keys remain shared roots and only matching product, publisher, or display-name values can become candidates. Machine-scope entries scan machine startup keys; current-user entries scan current-user startup keys.

The read-only scan provider also accepts an exact key below `HKU\<SID>\` or `HKEY_USERS\<SID>\` when the caller explicitly opts into an already-loaded user hive. This is deliberately narrow: the scanner does not enumerate accounts, load offline hives, or infer additional-user roots for standard uninstall. Registry mutation and deletion helpers remain restricted to `HKLM`/`HKCU`, so a user-hive scan candidate cannot silently become a mutation. Account enumeration, offline-hive loading, and integrated all-account review remain fixture/UI work.

## Current coverage

In-memory tests cover the shared-key owned-value case, unreadable keys, exclusions, cancellation, deterministic behavior, traversal bounds, dual machine-view root generation, and preserving same-path candidates across views. `apps/cli/tests/registry_scan.rs` drives the real `wcleaner-cli scan registry` entry point end-to-end against unique synthetic keys under `HKCU\Software\WCleaner\Fixtures`. Those tests cover the owned value in a shared key producing only a value candidate, ownership evidence and parent key context, requested x64/x86 view identity, configurable branch exclusions, missing roots, out-of-scope hive reporting, and explicit loaded-user-hive opt-in. They do not scan real user inventory or execute deletion.

Read-only local evidence after the change: `uninstall plan --stable-id 41e15b26239f2173` for Git completed without cancellation/truncation, found one x64 uninstall-key candidate, and reported the absent alternate x86 view as an issue rather than guessing. The end-to-end x64/x86 assertions prove that requested view identity is retained in scan results, but the constrained HKCU fixture is not evidence of physically separate machine-hive redirection. ACL-denied keys, additional users/offline hives, redirected HKLM fixtures, and destructive registry round-trips remain disposable-VM validation work and do not run on the development machine.
