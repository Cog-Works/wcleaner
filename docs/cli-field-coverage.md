# CLI inventory/export field coverage comparison

This page compares the current WCleaner CLI with the public Revo Uninstaller Pro 5.x online manual section "Command Line Support" fetched from <https://www.revouninstaller.com/online-manual/command-line-support/> on 2026-12-14. It is a documentation comparison, not parity evidence: the manual does not publish the exact column schema produced by its `/export` implementation, and no licensed Revo export sample is available in this repository.

## Manual-derived inventory/export requirements

| Manual behavior | Current WCleaner behavior | Coverage verdict |
| --- | --- | --- |
| Match program names with `*` and `?` wildcards | `inventory list` and `inventory export` accept repeated case-insensitive `--match` patterns. `*` and `?` are supported; backslash escapes wildcard characters. Matching covers stable ID, display name, version, publisher, install location, uninstall command, registry key, and product ID. | Implemented, broader than the manual's documented name-only matching. Exact name-only parity is not claimed. |
| Optionally show install location (`/i`) | Install location is present as `Install Location` in TXT, HTML, SpreadsheetML XLS, and CSV exports and in JSON inventory data. There is no column-selection flag equivalent to `/i`. | Field implemented; manual-style selective column flags absent. |
| Optionally show uninstall command (`/u`) | Uninstall command is present as `Uninstall Command` in tabular exports and in JSON inventory data. There is no column-selection flag equivalent to `/u`. | Field implemented; manual-style selective column flags absent. |
| Pause on each page (`/p`) | Non-interactive paging is implemented with `--offset` and `--limit`; there is no interactive press-a-key console pager. | Machine paging implemented; interactive `/p` behavior absent. |
| Help through `/?` or `/help` | Clap-generated `--help` exists for the CLI and subcommands. `/?` is not a supported spelling on this Windows CLI. | Help implemented with different spelling; `/help` and `/?` compatibility absent. |
| Export all installed programs in TXT | `inventory export --format txt --output <path>` writes all selected rows, subject to optional filters/paging. | Implemented. |
| Export all installed programs in HTML | `inventory export --format html --output <path>` writes all selected rows. | Implemented. |
| Export all installed programs in XLS | `inventory export --format xls --output <path>` writes SpreadsheetML XML with an `.xls`-compatible workbook shape. It is not binary BIFF `.xls` and not `.xlsx`. | Implemented with a format boundary. Real Microsoft Excel compatibility is untested. |
| Export all traced programs in TXT/HTML/XLS | `trace logs --export txt\|html\|xls --output <path>` writes the trace-library list through the same exporters. | Implemented for the library list. Individual trace archives remain portable JSON/ZIP or HTML report exports. |
| Include "all details/properties" in exports | Installed inventory exports currently contain 13 fields: stable ID, display name, version, publisher, install location, uninstall command, registry key, product ID, account scope, kind, size bytes, hidden, and system component. Traced-library exports contain 9 fields: log ID, display name, product ID, version, created epoch seconds, record count, automatic records, review records, and blocked records. | Partially implemented / not manually verifiable. The manual does not enumerate the reference fields, so exact field parity cannot be established without licensed reference output. |
| XLS export requires Microsoft Excel installed and correctly working | WCleaner writes SpreadsheetML directly and has no Excel dependency. On 2026-12-14 Windows Server 2022 x64, `where.exe excel` found no executable and `HKLM\SOFTWARE\Microsoft\Windows\CurrentVersion\App Paths\excel.exe` was absent, yet `inventory export --format xls --limit 3` exited 0 with 3 data rows and `trace logs --export xls` exited 0 with 20 data rows. Both outputs parsed as XML SpreadsheetML workbooks. | Missing-Excel behavior implemented differently from Revo and validated. Real Excel opening/compatibility remains untested. |

## Safety properties beyond the manual comparison

- TXT output sanitizes embedded control characters.
- HTML output XML-escapes untrusted values.
- Spreadsheet values beginning with `=`, `+`, `-`, or `@` are prefixed before XML encoding to reduce spreadsheet formula injection risk.
- Unicode values are preserved as Unicode text in JSON/HTML/SpreadsheetML output.

## Remaining gaps

- No licensed reference export sample exists, so the manual's phrase "all details/properties" cannot be fully field-mapped or closed.
- No interactive `/p` pager and no `/?`/`/help` aliases.
- No column-selection equivalents to `/i` and `/u`; tabular exports use the full fixed field set.
- SpreadsheetML is validated as XML, but Microsoft Excel is absent on this VM, so opening behavior in real Excel is untested.
- Wildcard matching is broader than documented Revo behavior; exact manual-compatible name-only matching has not been separately validated.
- Prerequisite WC-52 remains open, so this comparison does not make WC-70 closure-grade.
