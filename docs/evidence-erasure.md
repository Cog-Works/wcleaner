# Evidence erasure foundation

Implemented:

- A narrowly scoped regular-file erasure primitive that rejects directories and links, overwrites content for one to seven passes, truncates to zero, flushes each mutation, and then removes the file.
- Recursive erasure for explicitly selected disposable folders. The implementation pre-validates the whole tree, rejects symlinks/reparse points before mutation, removes nested files deepest-first, and returns file/directory/overwrite-byte counts.
- Typed `SecureErasure` approval targets and `SecurelyDeletePath` worker operations. The approved path, pass count, and user-data allowance are exact and cannot be widened by the elevated worker.
- CLI `secure-delete` requiring `--confirm-irreversible`; targets inside Documents/Desktop/Downloads additionally require `--allow-user-data`. Windows system and redirected/network paths are rejected before mutation.
- Worker output explicitly records that no recoverable backup exists and that physical media erasure is not guaranteed.
- Unit evidence on disposable synthetic folders proves recursive intended removal while a same-parent sibling survives; worker boundary evidence proves Windows-system targets fail before mutation.

CLI negative-control evidence on this Windows Server 2022 x64 machine:

- Missing irreversible confirmation exits `3` without mutation.
- A pass count of zero exits `4` without mutation.
- An already absent explicit path reports `already_absent` successfully without launching mutation.

Explicit safety boundaries:

- Erasure is separate from recoverable cleanup and creates no backup. Recovery/resume cannot restore erased content.
- No free-space wiping, alternate-stream erasure, filename/metadata scrubbing, hard-link distinction, or media-specific guarantees exist. Multi-pass overwriting is not a guarantee of physical erasure on SSDs, flash media, copy-on-write file systems, or devices with wear leveling.
- Recursive deletion remains vulnerable to filesystem race changes after pre-validation; failure stops the operation rather than following links or guessing.
- Real populated destructive validation is deliberately not run on this development machine. It requires a resettable disposable VM/volume, locked-file cases, hard-link cases, and negative-control round-trips.
