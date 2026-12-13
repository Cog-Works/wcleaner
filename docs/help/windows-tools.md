# Windows Tools guide

Windows Tools exposes a curated launcher for useful built-in operating-system tools. It is not a custom repair engine: it launches the operating system's own executable or shell verb.

## List tools before launching

```powershell
wcleaner-cli tools list
wcleaner-cli tools list --match "*disk*"
```

Review each tool ID, name, category, availability, architecture, elevation requirement, launch kind, and state-change classification. Missing tools are reported rather than silently substituted.

Some entries are direct executables. Others are shell targets or protocol-style targets, including Actions/Recovery entries such as recovery environment, System Restore, startup repair, restart-to-BIOS/UEFI, reset, Microsoft account, Defender Offline scan, and Windows Update recovery.

## Launch deliberately

```powershell
wcleaner-cli tools launch --id <TOOL_ID>
```

For entries classified as state-changing, use explicit confirmation:

```powershell
wcleaner-cli tools launch --id <TOOL_ID> --confirm-state-change
```

Read the exact target and expected effect first. A tool that opens settings is different from a tool that can reboot, scan offline, restore the system, reset Windows, or open recovery workflows. `--confirm-state-change` confirms only that you intend to launch the listed target; it does not approve every action the launched Windows tool may later offer.

## Failure handling

Treat failed launches as failed. A missing executable, unsupported shell target, wrong architecture, timeout, or failed post-launch proof is not success. Timeout behavior is not cancellation of the launched operating-system workflow.

Elevated entries report whether they require elevation; the launcher does not provide an arbitrary elevated command shell.

## Current limits

- No independent execution matrix has validated every tool outcome across all supported Windows releases.
- Some proof/repair checks remain structural rather than end-to-end operating-system validation.
- No GUI integration exists yet.
- The catalog does not replace official Windows documentation or support workflows.
