# Programs inventory and export guide

Inventory is read-only. Use it to establish exact program identity before planning an uninstall, exporting records, or comparing entries.

## Find a program

```powershell
wcleaner-cli inventory list
wcleaner-cli inventory list --match "*name*"
wcleaner-cli inventory list --include-hidden
```

Wildcard matching is case-insensitive and Unicode-aware. `*` matches any sequence and `?` matches one character. Repeat `--match` to widen the review set. Use `--offset` and `--limit` for paging large inventories.

The text output starts with the stable ID required by detail and uninstall commands. Do not rely on display name alone: names, publishers, and versions can repeat or change.

## Inspect exact identity

```powershell
wcleaner-cli inventory details --stable-id <STABLE_ID>
```

Review the display name, version, publisher, install location, uninstall command, registry key, product ID, account scope, kind, size, hidden state, system-component state, identity hash, scan roots, and whether the vendor uninstall command can be resolved safely.

A missing or ambiguous uninstall command is a stop condition for standard uninstall planning; it is not a reason to use forced cleanup automatically.

## Export inventory

```powershell
wcleaner-cli inventory export --format json --output inventory.json
wcleaner-cli inventory export --format txt --output inventory.txt
wcleaner-cli inventory export --format html --output inventory.html
wcleaner-cli inventory export --format xls --output inventory.xls
```

Exports use the same read-only inventory data. Spreadsheet output is SpreadsheetML XML rather than a modern `.xlsx` package. Formula-leading spreadsheet values are prefixed before XML encoding to reduce spreadsheet formula injection risk.

Treat exports as local sensitive system metadata. They can reveal installed software, user/account scope, paths, and security-relevant versions. Do not upload or share them unless the recipient needs that information.

## Current limits

- Numeric size fields are not wildcard-matchable.
- Traced-program inventory/export is incomplete because the traced-program library is not integrated into the product CLI yet.
- Field coverage has not been fully compared against the reference manual.
- Inventory presence does not prove ownership of every file or registry key associated with the program.
