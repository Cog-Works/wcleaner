# Installation tracing foundation

Implemented:

- Read-only bounded file-tree snapshots with normalized relative paths, file/directory type, size, modification time, read-only state, traversal issues, and truncation reporting.
- Deterministic added/removed/modified file snapshot diffing.
- Read-only typed registry snapshot capture and recursive diffing across keys and string/expand-string/multi-string/DWORD/QWORD/binary/unknown typed values, with case-insensitive path normalization.
- CLI snapshot capture and diff commands for disposable fixture validation.
- WC-51 schema-one normalized trace records in `wcleaner-tracing`: create, modify, delete, and rename operations; file, registry-key, and registry-value targets; before-state digests; ownership confidence; architecture; OS product/version/build; capture completeness; and scoped path placeholders.
- Deterministic trace normalization sorts by sequence, rejects duplicate sequences and unsupported schema versions, redacts operator profile paths and user SIDs, preserves only non-private metadata keys, and emits machine-readable automatic/review/blocked replay dispositions. Sequence numbers are unsigned and may start at zero; validation requires only that they are unique and strictly increasing in archive order. File path text normalizes slash direction and duplicate separators before scope mapping; lexical `.` or `..` input components are never scope-matched and instead fail closed as unmapped review data. Scoped file paths use portable forward-slash relative paths; an exact `.` represents the scoped root so WC-52 archive validation can round-trip nested and root file records. The same shared validator enforces schema/sequence ordering, portable target shape, sorted unique review reasons, canonical lowercase SHA-256 before-state digests, objective shared-resource/ownership/before-state/rename target-type and file-shape evidence consistency, exact automatic/review/blocked disposition consistency, exact replay summaries, and conservative identity rejection for WC-52 archives and WC-55 catalog records, including forward-slash user-profile spellings.
- Shared resources, low-confidence ownership, unscoped paths, mismatched before-state or rename target kinds, and missing mutation before-state require review. Incomplete captures or records are blocked and cannot auto-apply.

Verified locally with a synthetic temporary tree and a read-only `HKCU\Environment` registry capture: `one.txt` removal and `two.txt` addition were reported exactly, with no mutation outside the disposable directory. WC-51 unit tests verify deterministic repeated normalization, scoped `<ProgramFiles>`/`<UserProfile>` output without operator names, `<UserSid>` registry redaction, metadata redaction, duplicate/schema rejection, review-only shared or missing-before-state records, and blocked incomplete records.

Explicit gaps:

- Service/task/driver state, production process attribution, installer child-process correlation, snapshot compression, trace import validation commands, trace export formats, and traced-program inventory are not yet implemented. WC-06 prototype measurement and capture-direction evidence are in `docs/install-capture-benchmark.md`.
- Snapshots currently cover one caller-selected tree at a time and do not coordinate system-wide rollback or filter unrelated concurrent changes.
- No installer monitoring workflow, production capture adapter emitting schema-one records, or zgx tracing UI exists. The WC-51 normalizer is a data-contract library; real-time capture qualification remains WC-50.
