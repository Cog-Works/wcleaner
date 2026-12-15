# Evidence erasure foundation

Implemented:

- A narrowly scoped regular-file erasure primitive that rejects directories and links, overwrites content for one to seven passes, truncates to zero, flushes each mutation, and then removes the file.
- Recursive erasure for explicitly selected disposable folders. The implementation pre-validates the whole tree, rejects symlinks/reparse points before mutation, removes nested files deepest-first, and returns file/directory/overwrite-byte counts.
- Typed `SecureErasure` approval targets and `SecurelyDeletePath` worker operations. The approved path, pass count, and user-data allowance are exact and cannot be widened by the elevated worker.
- CLI `secure-delete` requiring `--confirm-irreversible`; targets inside Documents/Desktop/Downloads additionally require `--allow-user-data`. Windows system paths, volume roots, redirected/network paths, non-canonical drive-relative, dot-segment, alternate-stream, trailing-dot/space, or reserved-device-name paths, unknown/unavailable device types, DOS device aliases such as substituted drives, and unsupported device classes are rejected before mutation. Fixed, removable, and RAM-disk volumes may be reviewed; network devices are always refused.
- Scan-only review reports the resolved local drive type alongside content identity. Existence checks use `symlink_metadata`, so dangling links are still rejected as redirected targets instead of being misreported as absent. Reparse-point ancestry is rejected as redirection rather than followed to content outside the reviewed lexical tree. Protected-location policy is evaluated after expanding 8.3 short names in existing ancestors. The worker independently revalidates protected roots, redirection, device type, and the exact content fingerprint immediately before mutation.
- Worker output explicitly records that no recoverable backup exists and that physical media erasure is not guaranteed.
- End-to-end CLI and worker integration coverage exercises scan-only review, missing confirmation/fingerprint approval, stale fingerprints, dangling and parent reparse points, protected Windows roots, volume roots, redirected UNC syntax, ambiguous path syntax, short-name user-data aliases where 8.3 names are available, and unknown-device rejection against synthetic fixtures. The destructive positive-control worker test remains explicitly `#[ignore]`d for disposable environments.

CLI negative-control evidence on this Windows Server 2022 x64 machine:

- Missing irreversible confirmation exits `3` without mutation.
- A pass count of zero exits `4` without mutation.
- An already absent explicit path reports `already_absent` successfully without launching mutation.

Explicit safety boundaries:

- Erasure is separate from recoverable cleanup and creates no backup. Recovery/resume cannot restore erased content.
- Free-space wiping exists only as the separately documented `wipe free-space` CLI slice for explicitly selected fixed volumes (or explicitly allowed removable media). It currently lacks streaming progress, elevated-worker/journal integration, physical removable-media validation, SSD/TRIM validation, shadow-copy interaction evidence, and hard power-loss evidence. Alternate-stream erasure, filename/metadata scrubbing, hard-link distinction, and media-specific guarantees still do not exist. Multi-pass overwriting is not a guarantee of physical erasure on SSDs, flash media, copy-on-write file systems, or devices with wear leveling.
- Recursive deletion remains vulnerable to filesystem race changes after pre-validation; failure stops the operation rather than following links or guessing.
- Broad destructive validation is deliberately not run on this development machine. It requires a resettable disposable VM/volume, locked-file cases, hard-link cases, interruption cases, and negative-control round-trips. The positive control recorded below was limited to one synthetic file inside the disposable fixture lab and did not touch real user data.

Secure deletion now has an explicit two-phase CLI contract. `secure-delete --scan-only` performs read-only target review and emits file/directory counts, logical bytes, media warnings, and a SHA-256 fingerprint over the exact target tree including file content hashes, sizes, types, pass count, and user-data allowance. Mutation requires both `--confirm-irreversible` and `--approval-fingerprint`; the worker independently recomputes the fingerprint immediately before erasure and refuses changed content/type/tree shape. Combining scan-only with confirmation exits `4`; scan-only alone exits `0` and leaves the file intact. Synthetic evidence: a one-file three-byte preview emitted a 64-character fingerprint without mutation, a wrong fingerprint exited `3` with the file intact, and worker boundary evidence changed file content after review and proved the changed file survived. The post-fingerprint/pre-overwrite race cannot be fully closed without OS-level exclusive locking, so disposable fixture validation is still required.
Destructive erasure unit and worker end-to-end tests are explicitly `#[ignore]`d and therefore outside the default `cargo test --workspace` run. They may be executed only in a resettable disposable VM/volume with synthetic data, for example `cargo test -p wcleaner-backup secure_erasure_removes -- --ignored` or `cargo test -p wcleaner-elevated-worker worker_securely_deletes_only_the_exact_reviewed_disposable_tree -- --ignored`; they were not run as destructive validation on the development machine. Default workspace coverage exercises validation/fingerprint behavior but not irreversible deletion.


## Live secure-erasure evidence (synthetic fixture file)

A synthetic file in the fixture lab was securely deleted through the real elevated pipeline: scan-only preview produced a fingerprint, execution with `--confirm-irreversible` completed 1 item, the file verified absent afterwards, negative controls in the fixture were byte-identical, and output honestly reported `recoverable_backup_created: false` plus the SSD/flash non-guarantee note. This was a bounded positive control over synthetic data only, not destructive validation against the host's real files.

Runtime device-type rejection is now implemented for network, unknown/unavailable, and unsupported devices. Automated end-to-end coverage uses a syntactically redirected UNC target and an unmapped drive letter, so it never touches a real network device. A live mapped-network-drive rejection still requires disposable-VM evidence because the original Windows Server 2022 x64 VM had no such device. Substituted-drive alias rejection is likewise implemented through DOS-device mapping but remains unverified because hermetic tests do not mutate host drive mappings.
