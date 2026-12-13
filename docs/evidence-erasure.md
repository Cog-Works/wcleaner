# Evidence erasure foundation

Implemented:

- A narrowly scoped regular-file erasure primitive that rejects directories and links, overwrites content for one to seven passes, truncates to zero, flushes each mutation, and then removes the file.
- A disposable-directory unit test proves intended file removal and directory rejection.

Explicit safety boundaries:

- The primitive is not exposed in the CLI, GUI, approval engine, or elevated worker yet.
- Erasure must remain separate from recoverable cleanup and require explicit irreversible-operation confirmation plus negative-control validation before exposure.
- No directory recursion, free-space wiping, alternate-stream erasure, metadata scrubbing, or media-specific guarantees exist. Multi-pass overwriting is not a guarantee of physical erasure on SSDs, flash media, copy-on-write file systems, or devices with wear leveling.
