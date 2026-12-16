# CLI inventory/export field coverage comparison

This page compares the current WCleaner CLI with the public Revo Uninstaller Pro 5.x online manual section "Command Line Support" fetched from <https://www.revouninstaller.com/online-manual/command-line-support/> on 2026-12-14. It is a documentation comparison, not parity evidence: the manual does not publish the exact column schema produced by its `/export` implementation, and no licensed Revo export sample is available in this repository.

## Manual-derived inventory/export requirements

| Manual behavior | Current WCleaner behavior | Coverage verdict |
| --- | --- | --- |
| Match program names with `*` and `?` wildcards | `inventory list` and `inventory export` accept repeated case-insensitive `--match` patterns. `*` and `?` are supported; backslash escapes wildcard characters. Matching covers stable ID, display name, version, publisher, install location, uninstall command, registry key, and product ID. For manual-compatible name-only matching, `inventory list /m <pattern>` is translated to `--match-name` and matches only display names. | Implemented. Broad `--match` remains available as a WCleaner extension; `/m` now has the manual's name-only semantics. |
| Optionally show install location (`/i`) | Install location is present as `Install Location` in TXT, HTML, SpreadsheetML XLS, and CSV exports and in JSON inventory data. Legacy `inventory list` output includes it when `/i` or `--install-location` is supplied. | Implemented for list output; exports always use the full field set rather than manual-style column selection. |
| Optionally show uninstall command (`/u`) | Uninstall command is present as `Uninstall Command` in tabular exports and in JSON inventory data. Legacy `inventory list` output includes it when `/u` or `--uninstall-command` is supplied. | Implemented for list output; exports always use the full field set rather than manual-style column selection. |
| Pause on each page (`/p`) | Non-interactive paging is implemented with `--offset` and `--limit`. Legacy `inventory list` output also supports `/p`/`--interactive-page`; it emits a prompt after each page and waits for Enter before continuing. | Implemented with an interface boundary: Enter-to-continue rather than a full press-any-key console pager. |
| Help through `/?` or `/help` | Clap-generated `--help` exists for the CLI and subcommands. `/help` and `/?` are translated to `--help` at the top level and after subcommands; a slash-looking value consumed by `/m`/`--match-name` remains a literal match pattern. | Implemented. |
| Export all installed programs in TXT | `inventory export --format txt --output <path>` writes all selected rows, subject to optional filters/paging. Manual-compatible `/export <path> /all /txt` syntax is translated to the same exporter. | Implemented. |
| Export all installed programs in HTML | `inventory export --format html --output <path>` writes all selected rows. Manual-compatible `/export <path> /all /html` is also accepted. | Implemented. |
| Export all installed programs in XLS | `inventory export --format xls --output <path>` writes SpreadsheetML XML with an `.xls`-compatible workbook shape. Manual-compatible `/export <path> /all /xls` is also accepted. It is not binary BIFF `.xls` and not `.xlsx`. | Implemented with a format boundary. Real Microsoft Excel compatibility is untested. |
| Export all traced programs in TXT/HTML/XLS | `trace logs --export txt\|html\|xls --output <path>` writes the trace-library list through the same exporters. Manual-compatible `/export <path> /traced /txt\|/html\|/xls` is also accepted. | Implemented for the library list. Individual trace logs export as portable JSON/ZIP archives or text/HTML reports. |
| Include "all details/properties" in exports | Installed inventory exports currently contain 13 fields: stable ID, display name, version, publisher, install location, uninstall command, registry key, product ID, account scope, kind, size bytes, hidden, and system component. Traced-library exports contain 9 fields: log ID, display name, product ID, version, created epoch seconds, record count, automatic records, review records, and blocked records. | Partially implemented / not manually verifiable. The manual does not enumerate the reference fields, so exact field parity cannot be established without licensed reference output. |
| XLS export requires Microsoft Excel installed and correctly working | WCleaner writes SpreadsheetML directly and has no Excel dependency. On 2026-12-14 Windows Server 2022 x64, `where.exe excel` found no executable and `HKLM\SOFTWARE\Microsoft\Windows\CurrentVersion\App Paths\excel.exe` was absent, yet `inventory export --format xls --limit 3` exited 0 with 3 data rows and `trace logs --export xls` exited 0 with 20 data rows. Both outputs parsed as XML SpreadsheetML workbooks. | Missing-Excel behavior implemented differently from Revo and validated. Real Excel opening/compatibility remains untested. |

## Safety properties beyond the manual comparison

- TXT output sanitizes embedded control characters.
- HTML output XML-escapes untrusted values.
- Spreadsheet values beginning with `=`, `+`, `-`, or `@` are prefixed before XML encoding to reduce spreadsheet formula injection risk.
- Unicode values are preserved as Unicode text in JSON/HTML/SpreadsheetML output.

## Remaining gaps

- No licensed reference export sample exists, so the manual's phrase "all details/properties" cannot be fully field-mapped or closed.
- `/p` waits for Enter rather than emulating a press-any-key/full-console-screen pager.
- `/i` and `/u` affect legacy list output; tabular exports still use the full fixed field set rather than column selection.
- SpreadsheetML is validated as XML, but Microsoft Excel is absent on this VM, so opening behavior in real Excel is untested.
- Broad `--match` remains a superset of documented Revo behavior; `/m` now provides validated name-only matching.
- Prerequisite WC-52 remains open, so this comparison does not make WC-70 closure-grade.
